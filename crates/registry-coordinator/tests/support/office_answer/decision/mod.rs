// SPDX-License-Identifier: Apache-2.0
//! Genuine authored-project loader and synthetic fee service for the real
//! Casework + Coordinator `ask-for-decision` integration proof.
//!
//! Reuses `LocalDistrictIssuer`, `NativeCasework`, `CaseworkProxy`, and
//! `NativeCoordinator` from the parent `office_answer` harness without
//! duplicating any server or runtime setup.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::task::JoinHandle;

use super::{
    casework::{CaseworkOfficeProfile, CaseworkProfile},
    coordinator::CoordinatorSpec,
    fixture::{
        assert_only_closing_steps_warn, build_connections_with_messaging,
        parse_iso8601_duration_seconds, read_yaml, run_coordinatorctl, ExpectedDuty,
    },
    services::extract_exact_query,
    EphemeralRoot, LocalDistrictIssuer, PRIVATE_CANARY,
};

const VERBATIM_DECISION_CASEWORK_YAML: &[u8] = include_bytes!("casework.yaml");
const SAMPLE_CONTENT_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000001";

pub const DECISION_CANDIDATE_DIR_ENV: &str = "COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR";
pub const PERMITS_ISSUER: &str = "https://identity.permits.example.test";
pub const PERMITS_SOURCE_NAMESPACE: &str = "permits";

pub const CENTRAL_QUEUE: &str = "central";
pub const COASTAL_QUEUE: &str = "coastal";
pub const CENTRAL_POLICY_ID: &str = "central-permit-decision";
pub const CENTRAL_POLICY_VERSION: &str = "1";
pub const CENTRAL_POLICY_DIGEST: &str =
    "sha256:e9afa24f68084936e78a4974d9ef04ff8eb64af3657381bf302b454f7a508a79";
pub const COASTAL_POLICY_ID: &str = "coastal-permit-decision";
pub const COASTAL_POLICY_VERSION: &str = "1";
pub const COASTAL_POLICY_DIGEST: &str =
    "sha256:ff419d89191078832f230bbc7c9534c0db6f393b8abb53a66fdabc890cce5e9d";

/// Expected SHA-256 digest of the maintained starter service contract in
/// `products/coordinator/starters/officer-decision/packs/permits/service.yaml`.
pub const EXPECTED_DECISION_SERVICE_SHA256: &str =
    "840474d9961daf7fa3ee015bdaa2fab7b0d19a4e53340f8f8a0469bfe34b5c3f";

pub const EXPECTED_DECISION_TITLE: &str = "Should this permit be granted?";

pub const DECISION_CASEWORK_PROFILE: CaseworkProfile = CaseworkProfile {
    casework_yaml: VERBATIM_DECISION_CASEWORK_YAML,
    starter_service_rel:
        "../../products/coordinator/starters/officer-decision/packs/permits/service.yaml",
    pin_pointer_prefix: "/offers/decision/review/offices",
    offices: [
        CaseworkOfficeProfile {
            queue: CENTRAL_QUEUE,
            team: "central-officers",
            staff_subject: "officer-central-1",
            policy_id: CENTRAL_POLICY_ID,
            policy_version: CENTRAL_POLICY_VERSION,
        },
        CaseworkOfficeProfile {
            queue: COASTAL_QUEUE,
            team: "coastal-officers",
            staff_subject: "officer-coastal-1",
            policy_id: COASTAL_POLICY_ID,
            policy_version: COASTAL_POLICY_VERSION,
        },
    ],
};

#[derive(Default)]
struct FeeServiceState {
    fee_states: Mutex<BTreeMap<String, String>>,
    attempts: AtomicUsize,
    queries: Mutex<Vec<BTreeMap<String, String>>>,
}

/// Synthetic loopback HTTP service backing `GET /applications/fee` for the
/// downstream read-only action on the approved branch. Does not represent or
/// write to an external register.
pub struct FeeService {
    pub origin: String,
    state: Arc<FeeServiceState>,
    server: JoinHandle<()>,
}

impl FeeService {
    pub async fn start() -> Self {
        let state = Arc::new(FeeServiceState::default());
        let app = Router::new()
            .route("/applications/fee", get(handle_fee))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener for FeeService");
        let addr = listener
            .local_addr()
            .expect("read loopback addr for FeeService");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve FeeService");
        });
        Self {
            origin: format!("http://{addr}"),
            state,
            server,
        }
    }

    pub fn set_fee_state(&self, application: &str, state: &str) {
        self.state
            .fee_states
            .lock()
            .expect("lock fee_states")
            .insert(application.to_owned(), state.to_owned());
    }

    pub fn attempt_count(&self) -> usize {
        self.state.attempts.load(Ordering::SeqCst)
    }

    pub fn recorded_fee_queries(&self) -> Vec<BTreeMap<String, String>> {
        self.state.queries.lock().expect("lock fee queries").clone()
    }
}

impl Drop for FeeService {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn handle_fee(
    State(state): State<Arc<FeeServiceState>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    state.attempts.fetch_add(1, Ordering::SeqCst);
    let query = match extract_exact_query(pairs, &["application"]) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    state
        .queries
        .lock()
        .expect("lock fee queries")
        .push(query.clone());
    let application = &query["application"];
    let Some(fee_state) = state
        .fee_states
        .lock()
        .expect("lock fee_states")
        .get(application)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown fee application {application}") })),
        )
            .into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "application": application,
            "state": fee_state,
            "privateFeeNote": PRIVATE_CANARY,
        })),
    )
        .into_response()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionExpectedOutcomes {
    pub is_starter_control: bool,
    pub deciding_office: String,
    pub unchosen_office: String,
    pub review_title: String,
    pub decision_wait_step: String,
    pub reminder_after_seconds: Option<u32>,
    pub paid: ExpectedDuty,
    pub unpaid: ExpectedDuty,
    pub rejected: ExpectedDuty,
    pub changes_requested: ExpectedDuty,
    pub cancelled: ExpectedDuty,
    pub superseded: ExpectedDuty,
    pub timeout: ExpectedDuty,
}

pub struct AuthoredDecisionProject {
    pub source_label: String,
    pub project_dir: PathBuf,
    is_starter_control: bool,
    workflow: Value,
    _owned_root: Option<EphemeralRoot>,
}

impl AuthoredDecisionProject {
    pub fn load() -> Self {
        if let Some(dir) = std::env::var_os(DECISION_CANDIDATE_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
        {
            assert!(
                dir.is_dir(),
                "{DECISION_CANDIDATE_DIR_ENV} does not exist: {}",
                dir.display()
            );
            let (ok, report, stderr) = run_coordinatorctl(&[
                OsStr::new("check"),
                OsStr::new("--deny-warnings"),
                dir.as_os_str(),
            ]);
            assert!(
                ok,
                "supplied decision candidate {} failed coordinatorctl check --deny-warnings: report={report} stderr={stderr}",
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

        Self::promote_starter_for_office(CENTRAL_QUEUE)
    }

    /// Load a supplied `COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR` if set, or
    /// promote a reminder-enabled project from `products/coordinator/starters/officer-decision`
    /// with a 7-day conditional reminder on the `central` office.
    #[allow(dead_code)]
    pub fn load_or_promote_reminder() -> Self {
        if std::env::var_os(DECISION_CANDIDATE_DIR_ENV).is_some_and(|value| !value.is_empty()) {
            return Self::load();
        }
        Self::promote_starter(CENTRAL_QUEUE, Some(7 * 86_400))
    }

    pub fn promote_starter_for_office(office: &str) -> Self {
        Self::promote_starter(office, None)
    }

    fn promote_starter(office: &str, reminder_after_seconds: Option<u32>) -> Self {
        let is_starter_control = office == CENTRAL_QUEUE && reminder_after_seconds.is_none();
        let source_label = if reminder_after_seconds.is_some() {
            "starter:officer-decision:reminder".to_owned()
        } else if is_starter_control {
            "starter:officer-decision".to_owned()
        } else {
            format!("starter:officer-decision:{office}")
        };
        let root = EphemeralRoot::new("office-decision-promoted-");
        let draft_dir = root.path().join("draft");
        copy_decision_starter(&draft_dir);

        let reminder_deps_yaml = reminder_after_seconds.map(|_| {
            let deps_path = draft_dir.join("dependencies.yaml");
            let mut deps = read_yaml(&deps_path);
            deps["workLists"][office]["reminder"] = json!({
                "connection": "notices",
                "senderProfile": "transactional",
                "to": { "email": "central@example.invalid" },
                "locale": "en",
                "template": { "id": "check-current-reviews", "version": "1" }
            });
            let yaml =
                serde_norway::to_string(&deps).expect("serialize reminder dependencies.yaml");
            fs::write(&deps_path, &yaml).expect("write reminder dependencies.yaml");
            yaml
        });

        let mut choices = decision_choices_for_office(office);
        if let Some(after_seconds) = reminder_after_seconds {
            choices["placements"][0]["reminderAfterSeconds"] = json!(after_seconds);
        }
        fs::write(
            draft_dir.join("choices.json"),
            serde_json::to_vec_pretty(&choices).expect("serialize decision choices"),
        )
        .expect("write decision choices.json");

        let (plan_ok, planned, plan_stderr) = run_coordinatorctl(&[
            OsStr::new("author"),
            OsStr::new("--plan"),
            draft_dir.as_os_str(),
        ]);
        assert!(
            plan_ok,
            "coordinatorctl author --plan failed on {source_label}: report={planned} stderr={plan_stderr}"
        );
        let decision_activity = planned["activities"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["id"] == "permits.decision"))
            .unwrap_or_else(|| panic!("author --plan missing permits.decision: {planned}"));
        assert_eq!(
            decision_activity["kind"].as_str(),
            Some("ask-for-decision"),
            "permits.decision must expose kind=ask-for-decision"
        );
        assert_eq!(
            decision_activity
                .pointer("/review/purpose")
                .and_then(Value::as_str),
            Some("approval"),
            "permits.decision review.purpose must be 'approval'"
        );
        assert_eq!(
            decision_activity
                .pointer("/review/policiesVerified")
                .and_then(Value::as_bool),
            Some(false),
            "permits.decision review.policiesVerified must be false offline"
        );
        assert_eq!(
            decision_activity
                .pointer("/review/noDecision/taskStaysOpen")
                .and_then(Value::as_bool),
            Some(true),
            "permits.decision timeout must document taskStaysOpen=true"
        );

        let saved_draft = draft_dir.join("draft");
        fs::create_dir_all(&saved_draft).expect("create decision draft subdirectory");
        write_file_map(&saved_draft, &planned["files"], "author --plan");

        let mut examples = decision_starter_examples();
        if reminder_after_seconds.is_some() {
            let mut day_ten = examples[0].clone();
            day_ten["id"] = json!("day-ten");
            day_ten["reads"][0]["response"] =
                json!({ "status": "approved", "afterSeconds": 10 * 86_400 });
            day_ten["reads"][0]["reminder"] = json!("accepted");
            examples.last_mut().expect("still-open example")["reads"][0]["reminder"] =
                json!("accepted");
            examples.push(day_ten);
        }
        fs::write(
            draft_dir.join("examples.json"),
            serde_json::to_vec_pretty(&json!({
                "project": { "id": "permit-review", "label": "Decide on the application" },
                "examples": examples
            }))
            .expect("serialize decision examples"),
        )
        .expect("write decision examples.json");

        let (promote_ok, promoted, promote_stderr) = run_coordinatorctl(&[
            OsStr::new("author"),
            OsStr::new("--promote"),
            draft_dir.as_os_str(),
        ]);
        assert!(
            promote_ok,
            "coordinatorctl author --promote failed on {source_label}: report={promoted} stderr={promote_stderr}"
        );
        assert_only_closing_steps_warn(&promoted);

        let project_dir = root.path().join("checked");
        copy_decision_starter(&project_dir);
        if let Some(yaml) = reminder_deps_yaml {
            fs::write(project_dir.join("dependencies.yaml"), yaml)
                .expect("write checked reminder dependencies.yaml");
        }
        fs::create_dir_all(project_dir.join("fixtures")).expect("create decision fixtures dir");
        write_file_map(&project_dir, &promoted["files"], "author --promote");

        let (check_ok, report, stderr) = run_coordinatorctl(&[
            OsStr::new("check"),
            OsStr::new("--deny-warnings"),
            project_dir.as_os_str(),
        ]);
        assert!(
            check_ok,
            "promoted {source_label} failed coordinatorctl check --deny-warnings: report={report} stderr={stderr}"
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

    pub fn expected_outcomes(&self) -> DecisionExpectedOutcomes {
        let static_expected = resolve_static_decision_outcomes(
            &self.project_dir,
            &self.workflow,
            self.is_starter_control,
        );
        if self.is_starter_control {
            let expected = starter_decision_expected_outcomes();
            assert_eq!(
                static_expected, expected,
                "promoted decision starter drifted from explicit expectations"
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
                static_expected.review_title, EXPECTED_DECISION_TITLE,
                "supplied decision candidate must preserve the authored review title"
            );
            let all_duties = [
                ("paid", &static_expected.paid),
                ("unpaid", &static_expected.unpaid),
                ("rejected", &static_expected.rejected),
                ("changes-requested", &static_expected.changes_requested),
                ("cancelled", &static_expected.cancelled),
                ("superseded", &static_expected.superseded),
                ("timeout", &static_expected.timeout),
            ];
            let mut seen_outcomes = BTreeSet::new();
            for (name, duty) in all_duties {
                assert!(
                    !duty.outcome.is_empty() && !duty.office.is_empty() && !duty.work.is_empty(),
                    "decision candidate ending {name} must declare non-empty outcome, office, and followUp.work: {duty:?}"
                );
                assert!(
                    declared_offices.contains(duty.office.as_str()),
                    "decision candidate ending {name} office {:?} is not in workflow.workLists {:?}",
                    duty.office,
                    declared_offices
                );
                assert!(
                    seen_outcomes.insert(duty.outcome.as_str()),
                    "decision candidate ending {name} reused outcome {:?}",
                    duty.outcome
                );
            }
            static_expected
        }
    }

    pub fn coordinator_spec(
        &self,
        fee_origin: &str,
        casework_origin: &str,
        issuer: &LocalDistrictIssuer,
    ) -> CoordinatorSpec {
        self.coordinator_spec_with_messaging(fee_origin, casework_origin, None, issuer)
    }

    pub fn coordinator_spec_with_messaging(
        &self,
        fee_origin: &str,
        casework_origin: &str,
        messaging_origin: Option<&str>,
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
            "expected exactly one event trigger in decision workflow.yaml"
        );
        let (trigger_id, trigger) = triggers.iter().next().expect("event trigger");
        assert_eq!(
            trigger["source"].as_str(),
            Some(PERMITS_SOURCE_NAMESPACE),
            "decision event trigger source must be 'permits'"
        );
        let event_type = trigger["eventType"]
            .as_str()
            .expect("decision event trigger declares eventType")
            .to_owned();
        let data_schema = trigger["dataSchema"]
            .as_str()
            .expect("decision event trigger declares dataSchema")
            .to_owned();
        let connections = build_connections_with_messaging(
            &self.workflow,
            fee_origin,
            casework_origin,
            messaging_origin,
            issuer,
        );
        CoordinatorSpec {
            workflow_id,
            event_source_key: PERMITS_SOURCE_NAMESPACE.to_owned(),
            event_source: crate::office_answer::EVENT_SOURCE_ID.to_owned(),
            trigger_id: trigger_id.clone(),
            event_type,
            data_schema,
            project_dir: self.project_dir.clone(),
            connections,
        }
    }
}

fn write_file_map(dest: &Path, files: &Value, stage: &str) {
    for (name, body) in files
        .as_object()
        .unwrap_or_else(|| panic!("{stage} must emit files map"))
    {
        let target = dest.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create decision file parent");
        }
        fs::write(target, body.as_str().expect("emitted decision file text"))
            .expect("write emitted decision file");
    }
}

fn decision_starter_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/officer-decision")
}

fn copy_decision_starter(dest: &Path) {
    let source = decision_starter_dir();
    let service_bytes = fs::read(source.join("packs/permits/service.yaml"))
        .expect("read starter packs/permits/service.yaml");
    let actual_service_sha: String = Sha256::digest(&service_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        actual_service_sha, EXPECTED_DECISION_SERVICE_SHA256,
        "starter packs/permits/service.yaml SHA-256 mismatch"
    );
    fs::create_dir_all(dest.join("packs/permits")).expect("create packs/permits");
    for rel in [
        "dependencies.yaml",
        "packs/permits/pack.yaml",
        "packs/permits/service.yaml",
    ] {
        fs::copy(source.join(rel), dest.join(rel))
            .unwrap_or_else(|error| panic!("copy decision starter file {rel}: {error}"));
    }
}

fn decision_choices_for_office(office: &str) -> Value {
    let ending = |id: &str, from: &str, exit: &str, label: &str, office: &str, work: &str| {
        let meaning = match exit {
            "paid" => "granted",
            "rejected" => "refused",
            "cancelled" | "superseded" | "pending-at-limit" => "closed-without-decision",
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
    json!({
        "start": "permits.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {
            "office": "intake",
            "work": "Review the unfinished application."
        },
        "placements": [
            {
                "id": "work-1",
                "offer": "permits.decision",
                "from": "start",
                "exit": "next",
                "office": office,
                "waitSeconds": 1_209_600
            },
            {
                "id": "work-2",
                "offer": "permits.fee",
                "from": "work-1",
                "exit": "approved"
            }
        ],
        "endings": [
            ending("end-1", "work-2", "paid", "Ready to issue", "central", "Issue the permit."),
            ending("end-2", "work-2", "unpaid", "Fee outstanding", "intake", "Ask for the fee."),
            ending("end-3", "work-1", "rejected", "Refused", "central", "Send the refusal."),
            ending("end-4", "work-1", "changes-requested", "Corrections requested", "intake", "Ask for a corrected application."),
            ending("end-5", "work-1", "cancelled", "Request cancelled", "intake", "Find out why the request was cancelled."),
            ending("end-6", "work-1", "superseded", "Newer version submitted", "intake", "Check the newer version."),
            ending("end-7", "work-1", "pending-at-limit", "No decision in time", "coastal", "Follow up the open decision.")
        ],
        "joins": []
    })
}

fn decision_starter_examples() -> Vec<Value> {
    let example = |id: &str, decision_result: &str, fee_result: Option<&str>, end: (&str, &str)| {
        let mut reads = vec![json!({
            "id": "work-1",
            "query": { "activity": "street-market", "location": "harbour-square" },
            "result": decision_result
        })];
        if let Some(fee) = fee_result {
            reads.push(json!({
                "id": "work-2",
                "query": { "application": "application-21" },
                "result": fee
            }));
        }
        json!({
            "id": id,
            "start": {
                "application": "application-21",
                "version": "3",
                "contentDigest": SAMPLE_CONTENT_DIGEST,
                "activity": "street-market",
                "location": "harbour-square"
            },
            "events": {
                "permits.submitted": {
                    "/subject/recordReference": "application-21",
                    "/data/version": "3",
                    "/data/contentDigest": SAMPLE_CONTENT_DIGEST,
                    "/data/activity": "street-market",
                    "/data/location": "harbour-square"
                }
            },
            "reads": reads,
            "ending": end.0,
            "office": end.1
        })
    };
    vec![
        example("grant-paid", "approved", Some("paid"), ("end-1", "central")),
        example(
            "grant-unpaid",
            "approved",
            Some("unpaid"),
            ("end-2", "intake"),
        ),
        example("refuse", "rejected", None, ("end-3", "central")),
        example("correct", "changes-requested", None, ("end-4", "intake")),
        example("cancel", "cancelled", None, ("end-5", "intake")),
        example("supersede", "superseded", None, ("end-6", "intake")),
        example("still-open", "pending-at-limit", None, ("end-7", "coastal")),
    ]
}

fn starter_decision_expected_outcomes() -> DecisionExpectedOutcomes {
    let duty = |outcome: &str, office: &str, work: &str| ExpectedDuty {
        outcome: outcome.to_owned(),
        office: office.to_owned(),
        work: work.to_owned(),
    };
    DecisionExpectedOutcomes {
        is_starter_control: true,
        deciding_office: CENTRAL_QUEUE.to_owned(),
        unchosen_office: COASTAL_QUEUE.to_owned(),
        review_title: EXPECTED_DECISION_TITLE.to_owned(),
        decision_wait_step: "wait-work-1".to_owned(),
        reminder_after_seconds: None,
        paid: duty("end-1", "central", "Issue the permit."),
        unpaid: duty("end-2", "intake", "Ask for the fee."),
        rejected: duty("end-3", "central", "Send the refusal."),
        changes_requested: duty("end-4", "intake", "Ask for a corrected application."),
        cancelled: duty("end-5", "intake", "Find out why the request was cancelled."),
        superseded: duty("end-6", "intake", "Check the newer version."),
        timeout: duty("end-7", "coastal", "Follow up the open decision."),
    }
}

fn resolve_static_decision_outcomes(
    project_dir: &Path,
    workflow: &Value,
    is_starter_control: bool,
) -> DecisionExpectedOutcomes {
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
    let decision_id = placement_for("permits.decision");
    let fee_id = placement_for("permits.fee");

    assert_eq!(
        workflow
            .pointer(&format!("/workflow/activities/{decision_id}/kind"))
            .and_then(Value::as_str),
        Some("ask-for-decision"),
        "workflow.activities.{decision_id}.kind must be 'ask-for-decision'"
    );

    let deciding_office = placements
        .get(&decision_id)
        .and_then(|spec| spec["office"].as_str())
        .unwrap_or_else(|| {
            panic!("workflow.yaml missing authoring.placements.{decision_id}.office")
        })
        .to_owned();
    let (unchosen_office, expected_policy_id, expected_policy_version, expected_policy_digest) =
        match deciding_office.as_str() {
            CENTRAL_QUEUE => (
                COASTAL_QUEUE.to_owned(),
                CENTRAL_POLICY_ID,
                CENTRAL_POLICY_VERSION,
                CENTRAL_POLICY_DIGEST,
            ),
            COASTAL_QUEUE => (
                CENTRAL_QUEUE.to_owned(),
                COASTAL_POLICY_ID,
                COASTAL_POLICY_VERSION,
                COASTAL_POLICY_DIGEST,
            ),
            other => panic!("unsupported deciding office {other:?} on {decision_id}"),
        };

    let bindings = workflow
        .pointer("/workflow/bindings")
        .and_then(Value::as_object)
        .expect("workflow.yaml declares workflow.bindings");
    let decision_binding = bindings
        .get(&decision_id)
        .unwrap_or_else(|| panic!("workflow.yaml missing binding on {decision_id}"));
    let pinned_policy = decision_binding
        .pointer("/input/fields/policy/value")
        .unwrap_or_else(|| panic!("workflow.yaml missing literal policy on {decision_id}"));
    assert_eq!(
        pinned_policy["id"].as_str(),
        Some(expected_policy_id),
        "deciding office {deciding_office:?} must pin policy id {expected_policy_id}"
    );
    assert_eq!(
        pinned_policy["version"].as_str(),
        Some(expected_policy_version),
        "deciding office {deciding_office:?} must pin policy version {expected_policy_version}"
    );
    assert_eq!(
        pinned_policy["digest"].as_str(),
        Some(expected_policy_digest),
        "deciding office {deciding_office:?} must pin policy digest {expected_policy_digest}"
    );
    assert_eq!(
        decision_binding
            .pointer("/input/fields/context/fields/mode/value")
            .and_then(Value::as_str),
        Some("submitted")
    );
    let snapshot_keys: BTreeSet<&str> = decision_binding
        .pointer("/input/fields/context/fields/snapshot/fields")
        .and_then(Value::as_object)
        .expect("decision context snapshot fields")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        snapshot_keys,
        BTreeSet::from(["activity", "location"]),
        "decision context snapshot must disclose strictly activity and location"
    );
    let review_title = decision_binding
        .pointer("/input/fields/title/value")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("workflow.yaml missing literal title on {decision_id}"))
        .to_owned();

    let decision_wait_step = format!("wait-{decision_id}");
    let result_binding = bindings
        .get(&format!("result-{decision_id}"))
        .unwrap_or_else(|| panic!("workflow.yaml missing result-{decision_id} binding"));
    assert_eq!(
        result_binding
            .pointer("/choose/inputs/status/step")
            .and_then(Value::as_str),
        Some(decision_wait_step.as_str()),
        "decision routing must read status from {decision_wait_step}"
    );
    assert_eq!(
        result_binding
            .pointer("/choose/inputs/status/path")
            .and_then(Value::as_str),
        Some("/status"),
        "decision routing must branch on /status, never on outcome label"
    );

    let procedure_rel = workflow
        .pointer("/workflow/procedure")
        .and_then(Value::as_str)
        .expect("workflow.yaml declares workflow.procedure");
    let bpmn_xml = fs::read_to_string(project_dir.join(procedure_rel))
        .unwrap_or_else(|error| panic!("read {procedure_rel}: {error}"));
    let doc = roxmltree::Document::parse(&bpmn_xml)
        .unwrap_or_else(|error| panic!("parse {procedure_rel}: {error}"));

    let boundary_id = doc
        .descendants()
        .find(|node| {
            node.has_tag_name("boundaryEvent")
                && node.attribute("attachedToRef") == Some(decision_wait_step.as_str())
                && node.attribute("cancelActivity") != Some("false")
        })
        .and_then(|node| node.attribute("id"))
        .unwrap_or_else(|| {
            panic!("procedure.bpmn missing interrupting boundaryEvent on {decision_wait_step}")
        })
        .to_owned();

    let reminder_after_seconds = doc
        .descendants()
        .find(|node| {
            node.has_tag_name("boundaryEvent")
                && node.attribute("attachedToRef") == Some(decision_wait_step.as_str())
                && node.attribute("cancelActivity") == Some("false")
        })
        .map(|node| {
            let iso = node
                .descendants()
                .find(|child| child.has_tag_name("timeDuration"))
                .and_then(|child| child.text())
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .expect("non-interrupting reminder boundaryEvent must declare timeDuration");
            u32::try_from(parse_iso8601_duration_seconds(iso))
                .expect("reminder duration seconds fit in u32")
        });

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

    assert_eq!(
        flow_target(&format!("result-{decision_id}"), Some("approved")),
        fee_id,
        "approved exit must route to fee action {fee_id}"
    );
    let paid_end = flow_target(&format!("result-{fee_id}"), Some("paid"));
    let unpaid_end = flow_target(&format!("result-{fee_id}"), Some("unpaid"));
    let rejected_end = flow_target(&format!("result-{decision_id}"), Some("rejected"));
    let changes_end = flow_target(&format!("result-{decision_id}"), Some("changes-requested"));
    let cancelled_end = flow_target(&format!("result-{decision_id}"), Some("cancelled"));
    let superseded_end = flow_target(&format!("result-{decision_id}"), Some("superseded"));
    let timeout_end = flow_target(&boundary_id, None);

    DecisionExpectedOutcomes {
        is_starter_control,
        deciding_office,
        unchosen_office,
        review_title,
        decision_wait_step,
        reminder_after_seconds,
        paid: duty_for_end(&paid_end),
        unpaid: duty_for_end(&unpaid_end),
        rejected: duty_for_end(&rejected_end),
        changes_requested: duty_for_end(&changes_end),
        cancelled: duty_for_end(&cancelled_end),
        superseded: duty_for_end(&superseded_end),
        timeout: duty_for_end(&timeout_end),
    }
}
