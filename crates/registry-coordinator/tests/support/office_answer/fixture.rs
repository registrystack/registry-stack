// SPDX-License-Identifier: Apache-2.0
//! Genuine authored-project loader and native authoring refusal check.
//!
//! By default [`AuthoredProject::load`] copies the starter installation at
//! `products/coordinator/starters/officer-answer` and promotes a checked
//! project through `coordinatorctl author --plan` and `--promote`. When
//! `COORDINATOR_OFFICE_ANSWER_CANDIDATE_DIR` is set, it validates and uses that
//! supplied checked directory directly without duplicating any scenario code.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use super::{
    coordinator::CoordinatorSpec, coordinatorctl_command, EphemeralRoot, LocalDistrictIssuer,
    CANDIDATE_DIR_ENV, CASEWORK_AUDIENCE, CASEWORK_POLICY_ACCESSIBILITY_ID,
    CASEWORK_POLICY_ACCESSIBILITY_VERSION, CASEWORK_POLICY_REGIONAL_ID,
    CASEWORK_POLICY_REGIONAL_VERSION, CASEWORK_PRODUCER_CLIENT, CASEWORK_QUEUE_ACCESSIBILITY,
    CASEWORK_QUEUE_REGIONAL, MESSAGING_AUDIENCE,
};

const SAMPLE_PLAN_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const ACCESSIBILITY_POLICY_DIGEST: &str =
    "sha256:8acda4f8e389f6ca2ea56f581a8410d4d4729f48f868a8a7e0c37b4877b99e76";
const REGIONAL_ACCESS_POLICY_DIGEST: &str =
    "sha256:533345f3e02523dd9e093663b6f8ee62d551a92ece9b7e9c409122c6c7d1fbca";

/// Expected SHA-256 digest of the maintained one-install district service
/// definition in `products/coordinator/starters/officer-answer/packs/district/service.yaml`.
pub const EXPECTED_ONE_INSTALL_SERVICE_SHA256: &str =
    "d8c08dbcf65ead8391d44c4f40b142aef802d4501b43402cee29a40eaffa25e8";

pub const EXPECTED_QUESTION_TITLE: &str = "Which arrangement does the pupil need at this stop?";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedDuty {
    pub outcome: String,
    pub office: String,
    pub work: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedOutcomes {
    pub is_starter_control: bool,
    pub answering_office: String,
    pub unchosen_office: String,
    pub question_title: String,
    pub assessment_wait_step: String,
    pub assessment_observation_limit: u64,
    pub question_wait_step: String,
    pub incomplete: ExpectedDuty,
    pub served: ExpectedDuty,
    pub unserved: ExpectedDuty,
    pub withheld: ExpectedDuty,
    pub assessment_pending_timeout: ExpectedDuty,
    pub arranged: ExpectedDuty,
    pub refused: ExpectedDuty,
    pub not_suitable: ExpectedDuty,
    pub closed_without_answer: ExpectedDuty,
    pub question_timeout: ExpectedDuty,
}

/// Parse an ISO-8601 BPMN timer duration (`P[nD][T[nH][nM][nS]]`) into whole
/// seconds so expected observation budgets are derived independently from the
/// authored procedure rather than read from Coordinator runtime state.
pub fn parse_iso8601_duration_seconds(raw: &str) -> u64 {
    let rest = raw
        .strip_prefix('P')
        .unwrap_or_else(|| panic!("invalid ISO-8601 duration {raw:?}: missing leading 'P'"));
    let (date_part, time_part) = match rest.split_once('T') {
        Some((date, time)) => (date, time),
        None => (rest, ""),
    };
    let mut total: u64 = 0;
    let parse_component = |segment: &str, allowed: &[(char, u64)], total: &mut u64| {
        let mut digits = String::new();
        for ch in segment.chars() {
            if ch.is_ascii_digit() {
                digits.push(ch);
            } else {
                let value: u64 = digits
                    .parse()
                    .unwrap_or_else(|_| panic!("invalid number in ISO-8601 duration {raw:?}"));
                digits.clear();
                let (_, multiplier) =
                    allowed
                        .iter()
                        .find(|(unit, _)| *unit == ch)
                        .unwrap_or_else(|| {
                            panic!("unsupported unit {ch:?} in ISO-8601 duration {raw:?}")
                        });
                *total = total
                    .checked_add(
                        value
                            .checked_mul(*multiplier)
                            .expect("ISO-8601 duration overflow"),
                    )
                    .expect("ISO-8601 duration overflow");
            }
        }
        assert!(
            digits.is_empty(),
            "trailing digits without unit in ISO-8601 duration {raw:?}"
        );
    };
    parse_component(date_part, &[('D', 86_400)], &mut total);
    parse_component(time_part, &[('H', 3_600), ('M', 60), ('S', 1)], &mut total);
    assert!(total > 0, "ISO-8601 duration {raw:?} must be positive");
    total
}

/// Independently compute the bounded-poll observation budget for a wait
/// duration and provider polling interval floor (minimum 30s spacing).
pub fn compute_observation_limit(duration_seconds: u64, interval_seconds: u64) -> u64 {
    const MIN_SPACING_SECONDS: u64 = 30;
    1 + duration_seconds.div_ceil(interval_seconds.max(MIN_SPACING_SECONDS))
}

pub struct AuthoredProject {
    pub source_label: String,
    pub project_dir: PathBuf,
    is_starter_control: bool,
    workflow: Value,
    _owned_root: Option<EphemeralRoot>,
}

impl AuthoredProject {
    pub fn load() -> Self {
        if let Some(dir) = std::env::var_os(CANDIDATE_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
        {
            assert!(
                dir.is_dir(),
                "{CANDIDATE_DIR_ENV} does not exist: {}",
                dir.display()
            );
            let (ok, report, stderr) = run_coordinatorctl(&[
                OsStr::new("check"),
                OsStr::new("--deny-warnings"),
                dir.as_os_str(),
            ]);
            assert!(
                ok,
                "supplied candidate {} failed coordinatorctl check --deny-warnings: report={report} stderr={stderr}",
                dir.display()
            );
            let workflow = read_yaml(&dir.join("workflow.yaml"));
            return Self {
                source_label: format!("candidate:{}", dir.display()),
                project_dir: dir,
                is_starter_control: false,
                workflow,
                _owned_root: None,
            };
        }

        Self::promote_starter_for_office(CASEWORK_QUEUE_ACCESSIBILITY)
    }

    /// Promote the maintained one-install starter choosing `office` as the
    /// answering office (`"accessibility"` for the default starter control, or
    /// `"regional-access"` for the second-choice answering office with
    /// separate timeout and closure follow-up offices).
    pub fn promote_starter_for_office(office: &str) -> Self {
        let is_starter_control = office == CASEWORK_QUEUE_ACCESSIBILITY;
        let source_label = if is_starter_control {
            "starter:officer-answer".to_owned()
        } else {
            format!("starter:officer-answer:{office}")
        };
        let root = EphemeralRoot::new("office-answer-promoted-");
        let draft_dir = root.path().join("draft");
        copy_starter_installation(&draft_dir);
        fs::write(
            draft_dir.join("choices.json"),
            serde_json::to_vec_pretty(&starter_choices_for_office(office))
                .expect("serialize starter choices"),
        )
        .expect("write starter choices.json");

        let (plan_ok, planned, plan_stderr) = run_coordinatorctl(&[
            OsStr::new("author"),
            OsStr::new("--plan"),
            draft_dir.as_os_str(),
        ]);
        assert!(
            plan_ok,
            "coordinatorctl author --plan failed on starter ({office}): report={planned} stderr={plan_stderr}"
        );
        let saved_draft = draft_dir.join("draft");
        fs::create_dir_all(&saved_draft).expect("create draft subdirectory");
        for (name, body) in planned["files"]
            .as_object()
            .expect("author --plan emits files map")
        {
            let target = saved_draft.join(name);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create planned file parent");
            }
            fs::write(target, body.as_str().expect("planned file text"))
                .expect("write planned file");
        }

        fs::write(
            draft_dir.join("examples.json"),
            serde_json::to_vec_pretty(&json!({
                "project": { "id": "seat-review", "label": "Review the journey" },
                "examples": starter_examples_for_office(office)
            }))
            .expect("serialize starter examples"),
        )
        .expect("write starter examples.json");

        let (promote_ok, promoted, promote_stderr) = run_coordinatorctl(&[
            OsStr::new("author"),
            OsStr::new("--promote"),
            OsStr::new("--deny-warnings"),
            draft_dir.as_os_str(),
        ]);
        assert!(
            promote_ok,
            "coordinatorctl author --promote failed on starter ({office}): report={promoted} stderr={promote_stderr}"
        );

        let project_dir = root.path().join("checked");
        copy_starter_installation(&project_dir);
        fs::create_dir_all(project_dir.join("fixtures")).expect("create fixtures directory");
        for (name, body) in promoted["files"]
            .as_object()
            .expect("author --promote emits files map")
        {
            let target = project_dir.join(name);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create promoted file parent");
            }
            fs::write(target, body.as_str().expect("promoted file text"))
                .expect("write promoted file");
        }

        let (check_ok, report, stderr) = run_coordinatorctl(&[
            OsStr::new("check"),
            OsStr::new("--deny-warnings"),
            project_dir.as_os_str(),
        ]);
        assert!(
            check_ok,
            "promoted starter ({office}) failed coordinatorctl check --deny-warnings: report={report} stderr={stderr}"
        );
        let workflow = read_yaml(&project_dir.join("workflow.yaml"));
        Self {
            source_label,
            project_dir,
            is_starter_control,
            workflow,
            _owned_root: Some(root),
        }
    }

    /// Resolve expected outcomes and follow-up duties strictly from the
    /// pre-execution authored contract (explicit constants cross-checked
    /// against the promoted starter, or static BPMN + `workflow.yaml` bindings
    /// for a supplied candidate). Never derived from observed runtime outputs.
    pub fn expected_outcomes(&self) -> ExpectedOutcomes {
        let static_expected = resolve_static_expected_outcomes(
            &self.project_dir,
            &self.workflow,
            self.is_starter_control,
        );
        if self.is_starter_control {
            let expected = starter_expected_outcomes();
            assert_eq!(
                static_expected, expected,
                "promoted starter project drifted from explicit starter expectations"
            );
            expected
        } else {
            let declared_offices: BTreeSet<&str> = self
                .workflow
                .pointer("/workflow/workLists")
                .and_then(Value::as_object)
                .expect("workflow.yaml declares workflow.workLists")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                static_expected.question_title, EXPECTED_QUESTION_TITLE,
                "supplied candidate must preserve the authored question title"
            );
            assert_ne!(
                static_expected.assessment_wait_step, static_expected.question_wait_step,
                "bounded assessment wait must remain separate from question wait"
            );
            assert!(
                static_expected.assessment_observation_limit >= 2,
                "bounded assessment must derive a positive multi-observation budget, got {}",
                static_expected.assessment_observation_limit
            );
            assert_eq!(
                static_expected.arranged, static_expected.served,
                "supplied candidate must rejoin Arranged onto the exact same Seat review ending as Served"
            );
            assert_eq!(static_expected.served.office, "placements");
            assert_ne!(
                static_expected.incomplete.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.unserved.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.withheld.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.refused.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.assessment_pending_timeout.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.not_suitable.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.closed_without_answer.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.question_timeout.outcome,
                static_expected.served.outcome
            );
            assert_ne!(
                static_expected.assessment_pending_timeout.outcome,
                static_expected.question_timeout.outcome,
                "bounded assessment timeout must remain distinct from question timeout"
            );
            assert_ne!(
                static_expected.question_timeout.outcome,
                static_expected.closed_without_answer.outcome,
                "question timeout expiry must stay distinct from closed-without-answer"
            );
            assert_ne!(
                static_expected.question_timeout.outcome, static_expected.not_suitable.outcome,
                "question timeout expiry must stay distinct from not-suitable"
            );
            for (name, duty) in [
                ("incomplete", &static_expected.incomplete),
                ("served", &static_expected.served),
                ("unserved", &static_expected.unserved),
                ("withheld", &static_expected.withheld),
                (
                    "assessment-pending-timeout",
                    &static_expected.assessment_pending_timeout,
                ),
                ("arranged", &static_expected.arranged),
                ("refused", &static_expected.refused),
                ("not-suitable", &static_expected.not_suitable),
                (
                    "closed-without-answer",
                    &static_expected.closed_without_answer,
                ),
                ("question-timeout", &static_expected.question_timeout),
            ] {
                assert!(
                    !duty.outcome.is_empty() && !duty.office.is_empty() && !duty.work.is_empty(),
                    "supplied candidate ending {name} must declare non-empty outcome, office, and followUp.work: {duty:?}"
                );
                assert!(
                    declared_offices.contains(duty.office.as_str()),
                    "supplied candidate ending {name} office {:?} is not in workflow.workLists {:?}",
                    duty.office,
                    declared_offices
                );
            }
            static_expected
        }
    }

    pub fn coordinator_spec(
        &self,
        services_origin: &str,
        casework_origin: &str,
        issuer: &LocalDistrictIssuer,
    ) -> CoordinatorSpec {
        let workflow_id = self
            .workflow
            .pointer("/project/id")
            .and_then(Value::as_str)
            .expect("workflow.yaml declares project.id")
            .to_owned();
        let triggers = self
            .workflow
            .pointer("/workflow/eventTriggers")
            .and_then(Value::as_object)
            .expect("workflow.yaml declares workflow.eventTriggers");
        assert_eq!(
            triggers.len(),
            1,
            "expected exactly one event trigger in workflow.yaml"
        );
        let (trigger_id, trigger) = triggers.iter().next().expect("event trigger");
        assert_eq!(
            trigger["source"].as_str(),
            Some("district"),
            "event trigger source must be 'district'"
        );
        let event_type = trigger["eventType"]
            .as_str()
            .expect("event trigger declares eventType")
            .to_owned();
        let data_schema = trigger["dataSchema"]
            .as_str()
            .expect("event trigger declares dataSchema")
            .to_owned();

        let connections =
            build_connections(&self.workflow, services_origin, casework_origin, issuer);
        CoordinatorSpec {
            workflow_id,
            event_source_key: "district".to_owned(),
            event_source: super::EVENT_SOURCE_ID.to_owned(),
            trigger_id: trigger_id.clone(),
            event_type,
            data_schema,
            project_dir: self.project_dir.clone(),
            connections,
        }
    }
}

/// Prove through the native `coordinatorctl author --plan` contract that
/// routing `Served` into the answer-dependent `Check access arrangements`
/// activity is refused with `coordinator.procedure.join`.
pub fn assert_shared_answer_join_refused() {
    let root = EphemeralRoot::new("office-answer-refused-join-");
    let draft_dir = root.path().join("draft");
    copy_starter_installation(&draft_dir);
    let mut choices = starter_choices();
    choices["endings"]
        .as_array_mut()
        .expect("endings array")
        .retain(|ending| ending["id"] != "end-1");
    choices["endings"]
        .as_array_mut()
        .expect("endings")
        .push(json!({
            "id": "end-1",
            "from": "work-4",
            "exit": "arranged",
            "label": "Seat review",
            "followUp": { "office": "placements", "work": "Review seat availability." }
        }));
    choices["joins"]
        .as_array_mut()
        .expect("joins array")
        .retain(|join| join["to"] != "end-1");
    choices["joins"].as_array_mut().expect("joins").push(json!({
        "from": "work-2",
        "exit": "served",
        "to": "work-4"
    }));
    fs::write(
        draft_dir.join("choices.json"),
        serde_json::to_vec_pretty(&choices).expect("serialize invalid choices"),
    )
    .expect("write invalid choices.json");

    let (ok, report, stderr) = run_coordinatorctl(&[
        OsStr::new("author"),
        OsStr::new("--plan"),
        draft_dir.as_os_str(),
    ]);
    assert!(
        !ok,
        "coordinatorctl author --plan must refuse routing Served into answer-dependent work-4; report={report}"
    );
    let has_join_refusal = report["diagnostics"].as_array().is_some_and(|items| {
        items.iter().any(|diag| {
            diag["code"]
                .as_str()
                .is_some_and(|code| code == "coordinator.procedure.join")
        })
    });
    assert!(
        has_join_refusal,
        "expected coordinator.procedure.join refusal diagnostic, got report={report} stderr={stderr}"
    );
}

fn starter_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator/starters/officer-answer")
}

fn copy_starter_installation(dest: &Path) {
    let source = starter_dir();
    let service_bytes = fs::read(source.join("packs/district/service.yaml"))
        .expect("read starter packs/district/service.yaml");
    let actual_service_sha: String = Sha256::digest(&service_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        actual_service_sha, EXPECTED_ONE_INSTALL_SERVICE_SHA256,
        "starter packs/district/service.yaml SHA-256 mismatch; expected updated one-install service"
    );
    fs::create_dir_all(dest.join("packs/district")).expect("create packs/district");
    for rel in [
        "dependencies.yaml",
        "packs/district/pack.yaml",
        "packs/district/service.yaml",
    ] {
        fs::copy(source.join(rel), dest.join(rel))
            .unwrap_or_else(|error| panic!("copy starter file {rel}: {error}"));
    }
}

fn starter_choices() -> Value {
    starter_choices_for_office(CASEWORK_QUEUE_ACCESSIBILITY)
}

fn starter_choices_for_office(office: &str) -> Value {
    let ending = |id: &str, from: &str, exit: &str, label: &str, office: &str, work: &str| {
        let meaning = match exit {
            "served" => "granted",
            "pending-at-limit" | "closed-without-answer" => "closed-without-decision",
            _ => "other",
        };
        json!({
            "id": id,
            "from": from,
            "exit": exit,
            "label": label,
            "meaning": meaning,
            "followUp": { "office": office, "work": work }
        })
    };
    let closed_office = if office == CASEWORK_QUEUE_REGIONAL {
        "transport"
    } else {
        "accessibility"
    };
    json!({
        "start": "district.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {
            "office": "transport",
            "work": "Review the unfinished journey."
        },
        "placements": [
            { "id": "work-1", "offer": "district.selection", "from": "start", "exit": "next" },
            {
                "id": "work-2",
                "offer": "district.assessment",
                "from": "work-1",
                "exit": "selected",
                "waitSeconds": 86_400
            },
            {
                "id": "work-3",
                "offer": "district.opinion",
                "from": "work-2",
                "exit": "conditional",
                "office": office,
                "waitSeconds": 1_209_600
            },
            { "id": "work-4", "offer": "district.arrangements", "from": "work-3", "exit": "approved" }
        ],
        "endings": [
            ending("end-1", "work-2", "served", "Seat review", "placements", "Review seat availability."),
            ending("end-2", "work-1", "incomplete", "Journey incomplete", "transport", "Complete the journey selection."),
            ending("end-3", "work-2", "unserved", "Stop not served", "transport", "Review the stop."),
            ending("end-4", "work-2", "withheld", "Check publication", "transport", "Check publication with the source."),
            ending("end-5", "work-2", "pending-at-limit", "Still pending", "transport", "Check the outstanding report."),
            ending("end-6", "work-3", "not-suitable", "Access review", "accessibility", "Review access for this journey."),
            ending("end-7", "work-3", "closed-without-answer", "Question closed without answer", closed_office, "Reopen or reassign the accessibility question."),
            ending("end-8", "work-4", "refused", "Arrangements needed", "accessibility", "Arrange suitable access."),
            ending("end-9", "work-3", "pending-at-limit", "No opinion in time", "accessibility", "Answer the open question.")
        ],
        "joins": [
            { "from": "work-4", "exit": "arranged", "to": "end-1" }
        ]
    })
}

fn starter_expected_outcomes() -> ExpectedOutcomes {
    let duty = |outcome: &str, office: &str, work: &str| ExpectedDuty {
        outcome: outcome.to_owned(),
        office: office.to_owned(),
        work: work.to_owned(),
    };
    ExpectedOutcomes {
        is_starter_control: true,
        answering_office: CASEWORK_QUEUE_ACCESSIBILITY.to_owned(),
        unchosen_office: CASEWORK_QUEUE_REGIONAL.to_owned(),
        question_title: EXPECTED_QUESTION_TITLE.to_owned(),
        assessment_wait_step: "wait-work-2".to_owned(),
        assessment_observation_limit: 5,
        question_wait_step: "wait-work-3".to_owned(),
        incomplete: duty("end-2", "transport", "Complete the journey selection."),
        served: duty("end-1", "placements", "Review seat availability."),
        unserved: duty("end-3", "transport", "Review the stop."),
        withheld: duty("end-4", "transport", "Check publication with the source."),
        assessment_pending_timeout: duty("end-5", "transport", "Check the outstanding report."),
        arranged: duty("end-1", "placements", "Review seat availability."),
        refused: duty("end-8", "accessibility", "Arrange suitable access."),
        not_suitable: duty("end-6", "accessibility", "Review access for this journey."),
        closed_without_answer: duty(
            "end-7",
            "accessibility",
            "Reopen or reassign the accessibility question.",
        ),
        question_timeout: duty("end-9", "accessibility", "Answer the open question."),
    }
}

fn resolve_static_expected_outcomes(
    project_dir: &Path,
    workflow: &Value,
    is_starter_control: bool,
) -> ExpectedOutcomes {
    let placements = workflow
        .pointer("/authoring/placements")
        .and_then(Value::as_object)
        .expect("workflow.yaml declares authoring.placements");
    let placement_for = |offer: &str| -> String {
        placements
            .iter()
            .find_map(|(id, spec)| (spec["offer"].as_str() == Some(offer)).then(|| id.clone()))
            .unwrap_or_else(|| panic!("workflow.yaml missing placement for offer {offer}"))
    };
    let selection_id = placement_for("district.selection");
    let assessment_id = placement_for("district.assessment");
    let opinion_id = placement_for("district.opinion");
    let arrangements_id = placement_for("district.arrangements");

    let answering_office = placements
        .get(&opinion_id)
        .and_then(|spec| spec["office"].as_str())
        .unwrap_or_else(|| panic!("workflow.yaml missing authoring.placements.{opinion_id}.office"))
        .to_owned();
    let (unchosen_office, expected_policy_id, expected_policy_version, expected_policy_digest) =
        match answering_office.as_str() {
            CASEWORK_QUEUE_ACCESSIBILITY => (
                CASEWORK_QUEUE_REGIONAL.to_owned(),
                CASEWORK_POLICY_ACCESSIBILITY_ID,
                CASEWORK_POLICY_ACCESSIBILITY_VERSION,
                ACCESSIBILITY_POLICY_DIGEST,
            ),
            CASEWORK_QUEUE_REGIONAL => (
                CASEWORK_QUEUE_ACCESSIBILITY.to_owned(),
                CASEWORK_POLICY_REGIONAL_ID,
                CASEWORK_POLICY_REGIONAL_VERSION,
                REGIONAL_ACCESS_POLICY_DIGEST,
            ),
            other => panic!("unsupported answering office {other:?} on {opinion_id}"),
        };

    let bindings = workflow
        .pointer("/workflow/bindings")
        .and_then(Value::as_object)
        .expect("workflow.yaml declares workflow.bindings");
    let opinion_binding = bindings
        .get(&opinion_id)
        .unwrap_or_else(|| panic!("workflow.yaml missing binding on {opinion_id}"));
    let pinned_policy = opinion_binding
        .pointer("/input/fields/policy/value")
        .unwrap_or_else(|| panic!("workflow.yaml missing literal policy on {opinion_id}"));
    assert_eq!(
        pinned_policy["id"].as_str(),
        Some(expected_policy_id),
        "answering office {answering_office:?} must pin policy id {expected_policy_id}"
    );
    assert_eq!(
        pinned_policy["version"].as_str(),
        Some(expected_policy_version),
        "answering office {answering_office:?} must pin policy version {expected_policy_version}"
    );
    assert_eq!(
        pinned_policy["digest"].as_str(),
        Some(expected_policy_digest),
        "answering office {answering_office:?} must pin policy digest {expected_policy_digest}"
    );
    let question_title = opinion_binding
        .pointer("/input/fields/title/value")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("workflow.yaml missing literal title on {opinion_id}"))
        .to_owned();

    let procedure_rel = workflow
        .pointer("/workflow/procedure")
        .and_then(Value::as_str)
        .expect("workflow.yaml declares workflow.procedure");
    let bpmn_xml = fs::read_to_string(project_dir.join(procedure_rel))
        .unwrap_or_else(|error| panic!("read {procedure_rel}: {error}"));
    let doc = roxmltree::Document::parse(&bpmn_xml)
        .unwrap_or_else(|error| panic!("parse {procedure_rel}: {error}"));

    let boundary_for_wait = |wait_step: &str| -> (String, String) {
        let node = doc
            .descendants()
            .find(|node| {
                node.has_tag_name("boundaryEvent")
                    && node.attribute("attachedToRef") == Some(wait_step)
            })
            .unwrap_or_else(|| panic!("procedure.bpmn missing boundaryEvent on {wait_step}"));
        let id = node
            .attribute("id")
            .unwrap_or_else(|| panic!("boundaryEvent on {wait_step} missing id"))
            .to_owned();
        let duration = node
            .descendants()
            .find(|child| child.has_tag_name("timeDuration"))
            .and_then(|child| child.text())
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| panic!("boundaryEvent {id} missing timer timeDuration"))
            .to_owned();
        (id, duration)
    };
    let assessment_wait_step = format!("wait-{assessment_id}");
    let question_wait_step = format!("wait-{opinion_id}");
    let (assessment_boundary_id, assessment_duration_iso) =
        boundary_for_wait(&assessment_wait_step);
    let (question_boundary_id, _) = boundary_for_wait(&question_wait_step);
    let assessment_interval_seconds = workflow
        .pointer(&format!(
            "/operations/{assessment_id}/completions/report/intervalSeconds"
        ))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            panic!(
                "workflow.yaml missing operations.{assessment_id}.completions.report.intervalSeconds"
            )
        });
    let assessment_duration_seconds = parse_iso8601_duration_seconds(&assessment_duration_iso);
    let assessment_observation_limit =
        compute_observation_limit(assessment_duration_seconds, assessment_interval_seconds);

    let flow_target = |source_ref: &str, exit: Option<&str>| -> String {
        doc.descendants()
            .find_map(|node| {
                if !node.has_tag_name("sequenceFlow")
                    || node.attribute("sourceRef") != Some(source_ref)
                {
                    return None;
                }
                if let Some(expected_exit) = exit {
                    let cond = node
                        .children()
                        .find(|child| child.has_tag_name("conditionExpression"))
                        .and_then(|child| child.text())
                        .map(str::trim);
                    if cond != Some(expected_exit) && node.attribute("name") != Some(expected_exit)
                    {
                        return None;
                    }
                }
                node.attribute("targetRef").map(str::to_owned)
            })
            .unwrap_or_else(|| {
                panic!("procedure.bpmn missing sequenceFlow from {source_ref} exit={exit:?}")
            })
    };

    let duty_for_end = |end_id: &str| -> ExpectedDuty {
        let binding = bindings
            .get(end_id)
            .unwrap_or_else(|| panic!("workflow.yaml missing finish binding {end_id}"));
        assert_eq!(binding["type"].as_str(), Some("finish"));
        ExpectedDuty {
            outcome: binding["outcome"]
                .as_str()
                .unwrap_or_else(|| panic!("finish {end_id} missing outcome"))
                .to_owned(),
            office: binding
                .pointer("/followUp/office")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("finish {end_id} missing followUp.office"))
                .to_owned(),
            work: binding
                .pointer("/followUp/work")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("finish {end_id} missing followUp.work"))
                .to_owned(),
        }
    };

    let incomplete_end = flow_target(&format!("result-{selection_id}"), Some("incomplete"));
    let served_end = flow_target(&format!("result-{assessment_id}"), Some("served"));
    let unserved_end = flow_target(&format!("result-{assessment_id}"), Some("unserved"));
    let withheld_end = flow_target(&format!("result-{assessment_id}"), Some("withheld"));
    let assessment_timeout_end = flow_target(&assessment_boundary_id, None);
    let arranged_end = flow_target(&format!("result-{arrangements_id}"), Some("arranged"));
    let refused_end = flow_target(&format!("result-{arrangements_id}"), Some("refused"));
    let not_suitable_end = flow_target(&format!("result-{opinion_id}"), Some("not-suitable"));
    let closed_end = flow_target(
        &format!("result-{opinion_id}"),
        Some("closed-without-answer"),
    );
    let question_timeout_end = flow_target(&question_boundary_id, None);

    ExpectedOutcomes {
        is_starter_control,
        answering_office,
        unchosen_office,
        question_title,
        assessment_wait_step,
        assessment_observation_limit,
        question_wait_step,
        incomplete: duty_for_end(&incomplete_end),
        served: duty_for_end(&served_end),
        unserved: duty_for_end(&unserved_end),
        withheld: duty_for_end(&withheld_end),
        assessment_pending_timeout: duty_for_end(&assessment_timeout_end),
        arranged: duty_for_end(&arranged_end),
        refused: duty_for_end(&refused_end),
        not_suitable: duty_for_end(&not_suitable_end),
        closed_without_answer: duty_for_end(&closed_end),
        question_timeout: duty_for_end(&question_timeout_end),
    }
}

fn starter_examples_for_office(office: &str) -> Vec<Value> {
    let closed_office = if office == CASEWORK_QUEUE_REGIONAL {
        "transport"
    } else {
        "accessibility"
    };
    let example = |id: &str, results: &[&str], end: (&str, &str)| {
        let shown = json!({ "route": "R11", "stop": "S7", "planRevision": "2" });
        let reads: Vec<Value> = results
            .iter()
            .enumerate()
            .map(|(index, result)| {
                let mut read = json!({
                    "id": format!("work-{}", index + 1),
                    "query": shown,
                    "result": result
                });
                if index == 0 {
                    read["query"] = json!({ "application": "application-21" });
                }
                if *result == "selected" {
                    read["output"] = shown.clone();
                    read["output"]["planDigest"] = json!(SAMPLE_PLAN_DIGEST);
                }
                if *result == "approved" {
                    read["output"] = json!({ "arrangement": "boarding-ramp" });
                }
                if index == 3 {
                    read["query"]["arrangement"] = json!("boarding-ramp");
                }
                read
            })
            .collect();
        json!({
            "id": id,
            "start": { "application": "application-21" },
            "events": { "district.submitted": { "/subject/recordReference": "application-21" } },
            "reads": reads,
            "ending": end.0,
            "office": end.1
        })
    };
    let seat = ("end-1", "placements");
    vec![
        example("served", &["selected", "served"], seat),
        example(
            "arranged",
            &["selected", "conditional", "approved", "arranged"],
            seat,
        ),
        example(
            "refused",
            &["selected", "conditional", "approved", "refused"],
            ("end-8", "accessibility"),
        ),
        example(
            "not-suitable",
            &["selected", "conditional", "not-suitable"],
            ("end-6", "accessibility"),
        ),
        example(
            "closed",
            &["selected", "conditional", "closed-without-answer"],
            ("end-7", closed_office),
        ),
        example(
            "no-answer",
            &["selected", "conditional", "pending-at-limit"],
            ("end-9", "accessibility"),
        ),
        example("incomplete", &["incomplete"], ("end-2", "transport")),
        example(
            "unserved",
            &["selected", "unserved"],
            ("end-3", "transport"),
        ),
        example(
            "withheld",
            &["selected", "withheld"],
            ("end-4", "transport"),
        ),
        example(
            "pending",
            &["selected", "pending-at-limit"],
            ("end-5", "transport"),
        ),
    ]
}

pub(crate) fn build_connections(
    workflow: &Value,
    services_origin: &str,
    casework_origin: &str,
    issuer: &LocalDistrictIssuer,
) -> Value {
    build_connections_with_messaging(workflow, services_origin, casework_origin, None, issuer)
}

pub(crate) fn build_connections_with_messaging(
    workflow: &Value,
    services_origin: &str,
    casework_origin: &str,
    messaging_origin: Option<&str>,
    issuer: &LocalDistrictIssuer,
) -> Value {
    let operations = workflow
        .get("operations")
        .and_then(Value::as_object)
        .expect("workflow.yaml declares operations");
    let types = workflow.get("types").and_then(Value::as_object);
    let bindings = workflow
        .pointer("/workflow/bindings")
        .and_then(Value::as_object)
        .expect("workflow.yaml declares workflow.bindings");

    let mut connections = Map::new();
    let mut external_bindings: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, Value)> =
        BTreeMap::new();
    let mut casework_connection: Option<String> = None;
    let mut messaging_connection: Option<String> = None;

    for (op_name, op) in operations {
        let uses = op["uses"].as_str().expect("operation uses");
        let conn = op["connection"].as_str().expect("operation connection");
        match uses {
            "external.get/v1" => {
                let raw_schema = op
                    .get("responseSchema")
                    .expect("external.get/v1 declares responseSchema");
                let schema = match raw_schema.get("typeRef").and_then(Value::as_str) {
                    Some(name) => types
                        .and_then(|map| map.get(name))
                        .cloned()
                        .unwrap_or_else(|| panic!("unresolved responseSchema typeRef {name}")),
                    None => raw_schema.clone(),
                };
                let (paths, params) = collect_literal_http_inputs(bindings, op_name);
                assert!(
                    !paths.is_empty(),
                    "operation {op_name} on connection {conn} must bind a literal path"
                );
                let entry = external_bindings
                    .entry(conn.to_owned())
                    .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), schema.clone()));
                assert_eq!(
                    entry.2, schema,
                    "connection {conn} has conflicting responseSchema declarations"
                );
                entry.0.extend(paths);
                entry.1.extend(params);
            }
            "casework.submit-review-request/v1" => {
                assert!(
                    casework_connection
                        .as_deref()
                        .is_none_or(|existing| existing == conn),
                    "expected one Casework connection in workflow.yaml"
                );
                casework_connection = Some(conn.to_owned());
            }
            "messaging.submit-message/v1" => {
                assert!(
                    messaging_connection
                        .as_deref()
                        .is_none_or(|existing| existing == conn),
                    "expected one Messaging connection in workflow.yaml"
                );
                messaging_connection = Some(conn.to_owned());
            }
            "breg.read-record/v1" => {
                connections.insert(
                    conn.to_owned(),
                    json!({
                        "type": "breg",
                        "baseUrl": services_origin,
                        "profile": "coordinator",
                        "authorization": {
                            "tokenEndpoint": issuer.token_endpoint(),
                            "clientId": CASEWORK_PRODUCER_CLIENT,
                            "clientAssertionAudience": issuer.issuer(),
                            "signingKeyRef": "secret:file/client-key",
                            "resource": "urn:example:register",
                            "scopes": ["records:read"]
                        }
                    }),
                );
            }
            other => panic!("unsupported operation contract in office_answer harness: {other}"),
        }
    }

    for (conn, (paths, params, response_schema)) in external_bindings {
        connections.insert(
            conn,
            json!({
                "type": "external-http",
                "baseUrl": services_origin,
                "paths": paths.into_iter().collect::<Vec<_>>(),
                "queryParameters": params.into_iter().collect::<Vec<_>>(),
                "responseSchema": response_schema,
            }),
        );
    }

    let casework_conn = casework_connection.expect("workflow declares a Casework operation");
    connections.insert(
        casework_conn,
        json!({
            "type": "casework-review-producer",
            "baseUrl": casework_origin,
            "profile": "requester",
            "producer": "coordinator",
            "authorization": {
                "tokenEndpoint": issuer.token_endpoint(),
                "clientId": CASEWORK_PRODUCER_CLIENT,
                "clientAssertionAudience": issuer.issuer(),
                "signingKeyRef": "secret:file/client-key",
                "resource": CASEWORK_AUDIENCE,
                "scopes": ["casework:request"]
            },
            "resultCheckSeconds": 60
        }),
    );

    if let Some(messaging_conn) = messaging_connection {
        let base_url = messaging_origin.expect(
            "workflow declares messaging.submit-message/v1; supply a live Messaging origin",
        );
        connections.insert(
            messaging_conn,
            json!({
                "type": "messaging",
                "baseUrl": base_url,
                "authorization": {
                    "tokenEndpoint": issuer.token_endpoint(),
                    "clientId": CASEWORK_PRODUCER_CLIENT,
                    "clientAssertionAudience": issuer.issuer(),
                    "signingKeyRef": "secret:file/client-key",
                    "resource": MESSAGING_AUDIENCE,
                    "scopes": ["messaging:send"]
                }
            }),
        );
    }

    Value::Object(connections)
}

fn collect_literal_http_inputs(
    bindings: &Map<String, Value>,
    op_name: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut paths = BTreeSet::new();
    let mut params = BTreeSet::new();
    for step in bindings.values() {
        if step["type"].as_str() != Some("call") || step["operation"].as_str() != Some(op_name) {
            continue;
        }
        if let Some(path) = step
            .pointer("/input/fields/path/value")
            .and_then(Value::as_str)
        {
            paths.insert(path.to_owned());
        }
        if let Some(query_fields) = step
            .pointer("/input/fields/query/fields")
            .and_then(Value::as_object)
        {
            params.extend(query_fields.keys().cloned());
        }
    }
    (paths, params)
}

pub(crate) fn read_yaml(path: &Path) -> Value {
    let raw = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(&raw)
        .unwrap_or_else(|error| panic!("scan {}: {error}", path.display()))
        .unwrap_or_else(|| panic!("{} is empty", path.display()))
        .to_json_value()
}

pub(crate) fn run_coordinatorctl(args: &[&OsStr]) -> (bool, Value, String) {
    let output = coordinatorctl_command()
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("execute coordinatorctl");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report =
        serde_json::from_str::<Value>(&stdout).unwrap_or_else(|_| json!({ "rawStdout": stdout }));
    (output.status.success(), report, stderr)
}
