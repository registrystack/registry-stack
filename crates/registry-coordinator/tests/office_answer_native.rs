// SPDX-License-Identifier: Apache-2.0
//! Real Casework + Coordinator live integration suite for authored officer
//! questions (`ask-for-opinion`) and formal approval decisions
//! (`ask-for-decision`).
//!
//! Composes independently built `casework`, `caseworkctl`, `coordinator`, and
//! `coordinatorctl` executables over loopback HTTP using the maintained
//! `registry-casework-client`, verbatim `support/office_answer/casework.yaml`
//! and `support/office_answer/decision/casework.yaml`, and dedicated ephemeral
//! PostgreSQL schemas.
//!
//! By default the officer-question tests promote a genuine project from
//! `products/coordinator/starters/officer-answer` and the officer-decision
//! tests promote from `products/coordinator/starters/officer-decision` through
//! `coordinatorctl author`. Set `COORDINATOR_OFFICE_ANSWER_CANDIDATE_DIR` to
//! run the officer-question live tests against a supplied checked project, or
//! set `COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR` to run the officer-decision
//! live tests against a supplied checked decision project (for example a
//! Studio export) with no parallel scenario code.
//!
//! Timing acceleration note: visit 1 of the conditional test waits naturally
//! past Coordinator's 60-second `resultCheckSeconds` schedule with zero SQL
//! manipulation. Secondary visits, tamper checks, decision tests, and timeout
//! expiry advance only `completion_waits.not_before`/`timeout_at` and pending
//! `jobs.next_attempt_at` for the single target `run_id`, never altering
//! `runs.deadline_at`.

#![cfg(feature = "postgres-test")]

#[path = "support/office_answer/mod.rs"]
mod office_answer;

use std::{collections::BTreeMap, time::Duration};

use office_answer::{
    casework::NativeCasework,
    coordinator::NativeCoordinator,
    fixture::{assert_shared_answer_join_refused, AuthoredProject, ExpectedDuty, ExpectedOutcomes},
    require_distinct_databases,
    services::{CaseworkProxy, OfficeAnswerServices, ResultTamper, SelectionFixture},
    LocalDistrictIssuer, CASEWORK_SOURCE_NAMESPACE, PRIVATE_CANARY,
};
use registry_casework_client::{
    CaseworkClientError, CaseworkProblemCode, DecisionKind, ReviewRequestLifecycle,
    ReviewResultResponse, ReviewResultStatus, ReviewTaskContextData, ReviewTaskState,
    SupervisoryReviewTaskState,
};
use serde_json::{json, Value};

fn selection(route: &str, stop: &str, plan_revision: &str, plan_digest: &str) -> SelectionFixture {
    SelectionFixture::selected(route, stop, plan_revision, plan_digest, PRIVATE_CANARY)
}

fn digest(hex_char: char) -> String {
    format!(
        "sha256:{}",
        std::iter::repeat_n(hex_char, 64).collect::<String>()
    )
}

fn assert_no_canary(label: &str, value: &Value) {
    assert!(
        !value.to_string().contains(PRIVATE_CANARY),
        "{label} must never disclose the private canary"
    );
}

fn query_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn assert_expected_duty(label: &str, status: &Value, inspect: &Value, expected: &ExpectedDuty) {
    let observed_outcome = status["outcome"].as_str().unwrap_or("<none>");
    let observed_office = inspect["followUp"]["office"].as_str().unwrap_or("<none>");
    let observed_work = inspect["followUp"]["work"].as_str().unwrap_or("<none>");
    println!(
        "DUTY_CHECK label={label} expected=({}, {}, {:?}) observed=({}, {}, {:?})",
        expected.outcome,
        expected.office,
        expected.work,
        observed_outcome,
        observed_office,
        observed_work
    );
    assert_eq!(
        status["state"].as_str(),
        Some("finished"),
        "{label}: expected finished run, got {status}"
    );
    assert_eq!(
        observed_outcome, expected.outcome,
        "{label}: unexpected outcome"
    );
    assert_eq!(
        observed_office, expected.office,
        "{label}: unexpected followUp.office"
    );
    assert_eq!(
        observed_work, expected.work,
        "{label}: unexpected followUp.work"
    );
    assert_eq!(inspect["waits"], json!([]), "{label}: waits must be empty");
}

struct LiveStack {
    issuer: LocalDistrictIssuer,
    casework: NativeCasework,
    proxy: CaseworkProxy,
    services: OfficeAnswerServices,
    coordinator: NativeCoordinator,
    expected: ExpectedOutcomes,
    _project: AuthoredProject,
}

impl LiveStack {
    async fn start() -> Self {
        Self::start_project(AuthoredProject::load()).await
    }

    async fn start_project(project: AuthoredProject) -> Self {
        let _ = require_distinct_databases();
        let issuer = LocalDistrictIssuer::start().await;
        let casework = NativeCasework::start(&issuer).await;
        let proxy = CaseworkProxy::start(casework.origin.clone()).await;
        let services = OfficeAnswerServices::start().await;
        let expected = project.expected_outcomes();
        let spec = project.coordinator_spec(&services.origin, &proxy.origin, &issuer);
        let coordinator = NativeCoordinator::start(&issuer, spec).await;
        println!(
            "OFFICE_ANSWER_RUNTIME source={} workflow={} answeringOffice={} packageDigest={}",
            project.source_label,
            coordinator.workflow_id,
            expected.answering_office,
            coordinator.package_digest
        );
        Self {
            issuer,
            casework,
            proxy,
            services,
            coordinator,
            expected,
            _project: project,
        }
    }

    async fn stop(self) {
        drop(self.coordinator);
        drop(self.services);
        drop(self.proxy);
        drop(self.casework);
        self.issuer.stop().await;
    }
}

#[test]
fn native_authoring_refuses_answer_dependent_input_at_shared_step() {
    assert_shared_answer_join_refused();
}

#[test]
fn authored_regional_access_office_is_distinct_from_follow_up_offices() {
    let project = AuthoredProject::promote_starter_for_office("regional-access");
    let expected = project.expected_outcomes();
    assert_eq!(expected.answering_office, "regional-access");
    assert_eq!(expected.unchosen_office, "accessibility");
    assert_eq!(expected.question_timeout.office, "accessibility");
    assert_eq!(expected.closed_without_answer.office, "transport");
    assert_eq!(expected.served.office, "placements");
    assert_eq!(expected.arranged, expected.served);
}

#[test]
fn bounded_assessment_observation_budget_is_derived_from_duration_and_interval() {
    use office_answer::fixture::{compute_observation_limit, parse_iso8601_duration_seconds};

    assert_eq!(parse_iso8601_duration_seconds("P1D"), 86_400);
    assert_eq!(parse_iso8601_duration_seconds("PT25H"), 90_000);
    assert_eq!(parse_iso8601_duration_seconds("P1DT1H30M5S"), 91_805);
    assert_eq!(compute_observation_limit(86_400, 21_600), 5);
    assert_eq!(compute_observation_limit(90_000, 21_600), 6);
    assert_eq!(compute_observation_limit(43_200, 21_600), 3);

    let starter = AuthoredProject::promote_starter_for_office("accessibility");
    assert_eq!(starter.expected_outcomes().assessment_observation_limit, 5);
}

#[test]
fn authored_decision_contract_pins_approval_policies_and_separate_offices() {
    use office_answer::decision::AuthoredDecisionProject;

    let central = AuthoredDecisionProject::promote_starter_for_office("central");
    let expected_central = central.expected_outcomes();
    assert_eq!(expected_central.deciding_office, "central");
    assert_eq!(expected_central.unchosen_office, "coastal");
    assert_eq!(expected_central.timeout.office, "coastal");
    assert_eq!(expected_central.cancelled.office, "intake");
    assert_eq!(expected_central.paid.office, "central");

    let coastal = AuthoredDecisionProject::promote_starter_for_office("coastal");
    let expected_coastal = coastal.expected_outcomes();
    assert_eq!(expected_coastal.deciding_office, "coastal");
    assert_eq!(expected_coastal.unchosen_office, "central");
    assert_eq!(expected_coastal.timeout.office, "coastal");
    assert_eq!(expected_coastal.cancelled.office, "intake");
}

#[test]
fn authored_explain_projects_verified_office_and_deadline_label_for_answer_and_decision() {
    use office_answer::{coordinatorctl_command, decision::AuthoredDecisionProject};

    let explain_json = |dir: &std::path::Path| -> Value {
        let output = coordinatorctl_command()
            .args(["--format", "json", "check", "--deny-warnings", "--explain"])
            .arg(dir)
            .output()
            .expect("run coordinatorctl check --explain");
        assert!(
            output.status.success(),
            "check --explain failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("parse explain JSON")
    };

    let answer = AuthoredProject::promote_starter_for_office("regional-access");
    let answer_report = explain_json(&answer.project_dir);
    let expected_answer_office = json!({ "id": "regional-access", "label": "Regional access" });
    assert_eq!(
        answer_report["presentation"]["steps"]["work-3"]["procedure"]["group"]["office"],
        expected_answer_office
    );
    let answer_step = answer_report["steps"]
        .as_array()
        .expect("steps array")
        .iter()
        .find(|step| step["id"] == "work-3")
        .expect("work-3 step");
    assert_eq!(
        answer_step["presentation"]["procedure"]["group"]["office"],
        expected_answer_office
    );
    assert_eq!(answer_report["deadlineFollowUp"]["office"], "transport");
    assert_eq!(
        answer_report["deadlineFollowUp"]["officeLabel"],
        "Transport"
    );

    let decision = AuthoredDecisionProject::promote_starter_for_office("coastal");
    let decision_report = explain_json(&decision.project_dir);
    let expected_decision_office = json!({ "id": "coastal", "label": "Coastal permits" });
    assert_eq!(
        decision_report["presentation"]["steps"]["work-1"]["procedure"]["group"]["office"],
        expected_decision_office
    );
    let decision_step = decision_report["steps"]
        .as_array()
        .expect("steps array")
        .iter()
        .find(|step| step["id"] == "work-1")
        .expect("work-1 step");
    assert_eq!(
        decision_step["presentation"]["procedure"]["group"]["office"],
        expected_decision_office
    );
    assert_eq!(decision_report["deadlineFollowUp"]["office"], "intake");
    assert_eq!(
        decision_report["deadlineFollowUp"]["officeLabel"],
        "Applications desk"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fee_service_counts_arrivals_before_query_validation() {
    use office_answer::decision::FeeService;

    let fee = FeeService::start().await;
    fee.set_fee_state("app-fee-1", "paid");
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("build loopback client");

    let bad = client
        .get(format!(
            "{}/applications/fee?application=app-fee-1&extra=unexpected",
            fee.origin
        ))
        .send()
        .await
        .expect("send malformed fee query");
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(
        fee.attempt_count(),
        1,
        "malformed fee arrival must still increment attempt_count before validation refuses it"
    );
    assert!(
        fee.recorded_fee_queries().is_empty(),
        "malformed fee arrival must not be recorded as a valid query"
    );

    let ok = client
        .get(format!(
            "{}/applications/fee?application=app-fee-1",
            fee.origin
        ))
        .send()
        .await
        .expect("send valid fee query");
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    assert_eq!(fee.attempt_count(), 2);
    assert_eq!(
        fee.recorded_fee_queries(),
        vec![query_map(&[("application", "app-fee-1")])]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_retains_dropped_create_id_sent_before_subscribe() {
    use axum::{http::StatusCode, routing::post, Json, Router};
    use uuid::Uuid;

    let expected_id = Uuid::new_v4();
    let app = Router::new().route(
        "/v1/review-requests",
        post(move || async move {
            (
                StatusCode::CREATED,
                Json(json!({ "requestId": expected_id })),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream Casework");
    let addr = listener.local_addr().expect("read mock upstream addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve mock upstream Casework");
    });

    let proxy = CaseworkProxy::start(format!("http://{addr}")).await;
    proxy.arm_drop_first_create_response();

    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("build loopback client");
    let response = client
        .post(format!("{}/v1/review-requests", proxy.origin))
        .json(&json!({ "synthetic": true }))
        .send()
        .await
        .expect("send create request through proxy");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Subscribe only AFTER the dropped-create event has already been sent.
    let observed = proxy.wait_for_dropped_create(Duration::from_secs(2)).await;
    assert_eq!(observed, expected_id);

    drop(proxy);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn services_reject_extra_query_parameters_and_record_exact_queries() {
    let services = OfficeAnswerServices::start().await;
    services.set_application(
        "app-q-1",
        selection("R11", "S7", "2", &digest('1')),
        "conditional",
        "arranged",
    );
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("build loopback client");

    for (label, path_and_query) in [
        (
            "selection-extra",
            "/applications/selection?application=app-q-1&extra=unexpected",
        ),
        (
            "selection-duplicate",
            "/applications/selection?application=app-q-1&application=app-q-1",
        ),
        (
            "assessment-extra",
            "/stops/assessment?route=R11&stop=S7&planRevision=2&extra=unexpected",
        ),
        (
            "arrangements-extra",
            "/journeys/arrangements?route=R11&stop=S7&planRevision=2&arrangement=escort&extra=unexpected",
        ),
    ] {
        let status = client
            .get(format!("{}{path_and_query}", services.origin))
            .send()
            .await
            .expect("send extra-param query")
            .status();
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "{label} must reject unexpected or duplicate query parameters"
        );
    }

    assert_eq!(
        client
            .get(format!(
                "{}/applications/selection?application=app-q-1",
                services.origin
            ))
            .send()
            .await
            .expect("valid selection query")
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!(
                "{}/stops/assessment?route=R11&stop=S7&planRevision=2",
                services.origin
            ))
            .send()
            .await
            .expect("valid assessment query")
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!(
                "{}/journeys/arrangements?route=R11&stop=S7&planRevision=2&arrangement=escort",
                services.origin
            ))
            .send()
            .await
            .expect("valid arrangements query")
            .status(),
        reqwest::StatusCode::OK
    );

    assert_eq!(
        services.recorded_selection_queries(),
        vec![query_map(&[("application", "app-q-1")])]
    );
    assert_eq!(
        services.recorded_assessment_queries(),
        vec![query_map(&[
            ("route", "R11"),
            ("stop", "S7"),
            ("planRevision", "2"),
        ])]
    );
    let arrangements = services.recorded_arrangement_calls();
    assert_eq!(arrangements.len(), 1);
    assert_eq!(
        arrangements[0].query,
        query_map(&[
            ("route", "R11"),
            ("stop", "S7"),
            ("planRevision", "2"),
            ("arrangement", "escort"),
        ])
    );

    // Incomplete selection returns state=incomplete with no journey object.
    services.set_incomplete_application("app-q-inc", PRIVATE_CANARY);
    let incomplete_body: Value = client
        .get(format!(
            "{}/applications/selection?application=app-q-inc",
            services.origin
        ))
        .send()
        .await
        .expect("incomplete selection query")
        .json()
        .await
        .expect("parse incomplete selection JSON");
    assert_eq!(incomplete_body["state"], "incomplete");
    assert!(incomplete_body.get("journey").is_none());

    // Sequenced stop assessments return each pending observation in order
    // before settling on the final finding.
    services.set_application_with_assessment_sequence(
        "app-q-seq",
        selection("R19", "S3", "1", &digest('9')),
        &["pending", "pending", "served"],
        "arranged",
    );
    let mut findings = Vec::new();
    for _ in 0..3 {
        let body: Value = client
            .get(format!(
                "{}/stops/assessment?route=R19&stop=S3&planRevision=1",
                services.origin
            ))
            .send()
            .await
            .expect("sequenced assessment query")
            .json()
            .await
            .expect("parse sequenced assessment JSON");
        findings.push(body["finding"].as_str().unwrap_or_default().to_owned());
    }
    assert_eq!(findings, vec!["pending", "pending", "served"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn bounded_assessment_and_selection_cover_incomplete_unserved_withheld_still_pending_and_last_observation(
) {
    let stack = LiveStack::start().await;
    assert_ne!(
        stack.expected.assessment_wait_step,
        stack.expected.question_wait_step
    );

    // 1. Incomplete selection: 0 stop-assessment, Casework, or arrangement calls.
    stack
        .services
        .set_incomplete_application("app-incomplete-1", PRIVATE_CANARY);
    let run_incomplete = stack
        .coordinator
        .admit_signed_event("evt-incomplete-1", "app-incomplete-1", 1)
        .await;
    let status_incomplete = stack
        .coordinator
        .wait_for_state(run_incomplete, "finished", Duration::from_secs(30))
        .await;
    assert_no_canary("incomplete status", &status_incomplete);
    let inspect_incomplete = stack.coordinator.inspect(run_incomplete).await;
    assert_no_canary("incomplete inspection", &inspect_incomplete);
    assert_expected_duty(
        "incomplete",
        &status_incomplete,
        &inspect_incomplete,
        &stack.expected.incomplete,
    );
    assert_eq!(
        stack.services.recorded_selection_queries(),
        vec![query_map(&[("application", "app-incomplete-1")])]
    );
    assert!(
        stack.services.recorded_assessment_queries().is_empty(),
        "missing selection must make 0 stop-assessment calls"
    );
    assert!(stack.proxy.recorded_calls().is_empty());
    assert!(stack.services.recorded_arrangement_calls().is_empty());

    // 2. Unserved stop: exact duty, exact queries, 0 Casework calls.
    stack.services.set_application(
        "app-unserved-1",
        selection("R41", "S1", "2", &digest('2')),
        "unserved",
        "arranged",
    );
    let run_unserved = stack
        .coordinator
        .admit_signed_event("evt-unserved-1", "app-unserved-1", 1)
        .await;
    let status_unserved = stack
        .coordinator
        .wait_for_state(run_unserved, "finished", Duration::from_secs(30))
        .await;
    let inspect_unserved = stack.coordinator.inspect(run_unserved).await;
    assert_no_canary("unserved inspection", &inspect_unserved);
    assert_expected_duty(
        "unserved",
        &status_unserved,
        &inspect_unserved,
        &stack.expected.unserved,
    );

    // 3. Withheld stop report: exact duty, exact queries, 0 Casework calls.
    stack.services.set_application(
        "app-withheld-1",
        selection("R42", "S2", "3", &digest('3')),
        "withheld",
        "arranged",
    );
    let run_withheld = stack
        .coordinator
        .admit_signed_event("evt-withheld-1", "app-withheld-1", 1)
        .await;
    let status_withheld = stack
        .coordinator
        .wait_for_state(run_withheld, "finished", Duration::from_secs(30))
        .await;
    let inspect_withheld = stack.coordinator.inspect(run_withheld).await;
    assert_no_canary("withheld inspection", &inspect_withheld);
    assert_expected_duty(
        "withheld",
        &status_withheld,
        &inspect_withheld,
        &stack.expected.withheld,
    );

    // 4. Finding on the last observation of bounded stop assessment (obs 1..N-1
    //    return pending, obs N = observationLimit returns served).
    stack.services.set_application(
        "app-last-obs-1",
        selection("R43", "S3", "4", &digest('4')),
        "pending",
        "arranged",
    );
    let assessment_before_last_obs = stack.services.recorded_assessment_queries().len();
    let run_last_obs = stack
        .coordinator
        .admit_signed_event("evt-last-obs-1", "app-last-obs-1", 1)
        .await;
    let (status_obs1, inspect_obs1) = stack
        .coordinator
        .wait_for_wait_observations(
            run_last_obs,
            &stack.expected.assessment_wait_step,
            1,
            Duration::from_secs(20),
        )
        .await;
    let last_obs_deadline = status_obs1["deadlineAt"]
        .as_str()
        .expect("run_last_obs carries deadlineAt")
        .to_owned();
    let expected_obs_limit = stack.expected.assessment_observation_limit;
    let obs_limit = inspect_obs1["waits"][0]["observationLimit"]
        .as_u64()
        .expect("bounded-poll wait exposes observationLimit");
    println!(
        "OBSERVATION_BUDGET_CHECK step={} expected={} observed={}",
        stack.expected.assessment_wait_step, expected_obs_limit, obs_limit
    );
    assert_eq!(
        obs_limit, expected_obs_limit,
        "runtime observationLimit must equal independently derived duration/interval budget"
    );
    assert_eq!(
        inspect_obs1["waits"][0]["step"].as_str(),
        Some(stack.expected.assessment_wait_step.as_str())
    );

    let mut remaining_findings: Vec<&str> = vec!["pending"; (expected_obs_limit - 2) as usize];
    remaining_findings.push("served");
    stack
        .services
        .set_assessment_sequence("R43", "S3", "4", &remaining_findings);

    // Timing acceleration: advance only wait-work-2 not_before for run_last_obs.
    for next_obs in 2..expected_obs_limit {
        stack
            .coordinator
            .advance_wait_not_before(run_last_obs, &stack.expected.assessment_wait_step)
            .await;
        stack
            .coordinator
            .wait_for_wait_observations(
                run_last_obs,
                &stack.expected.assessment_wait_step,
                next_obs,
                Duration::from_secs(20),
            )
            .await;
    }
    assert_eq!(
        stack.services.recorded_assessment_queries().len() - assessment_before_last_obs,
        (expected_obs_limit - 1) as usize,
        "all observations prior to expected_obs_limit must remain pending"
    );
    stack
        .coordinator
        .advance_wait_not_before(run_last_obs, &stack.expected.assessment_wait_step)
        .await;
    let status_last_obs = stack
        .coordinator
        .wait_for_state(run_last_obs, "finished", Duration::from_secs(30))
        .await;
    let inspect_last_obs = stack.coordinator.inspect(run_last_obs).await;
    assert_eq!(
        status_last_obs["deadlineAt"].as_str(),
        Some(last_obs_deadline.as_str())
    );
    assert_expected_duty(
        "last-observation-served",
        &status_last_obs,
        &inspect_last_obs,
        &stack.expected.served,
    );
    assert_eq!(
        stack.services.recorded_assessment_queries().len() - assessment_before_last_obs,
        expected_obs_limit as usize,
        "finding on the last observation must settle on observation #{expected_obs_limit}"
    );

    // 5. Still pending: bounded assessment timeout expires wait-work-2 only,
    //    separate from question timeout (wait-work-3), with 0 Casework calls.
    stack.services.set_application(
        "app-still-pending-1",
        selection("R44", "S4", "5", &digest('5')),
        "pending",
        "arranged",
    );
    let run_pending = stack
        .coordinator
        .admit_signed_event("evt-still-pending-1", "app-still-pending-1", 1)
        .await;
    let (pending_before, pending_inspect_1) = stack
        .coordinator
        .wait_for_wait_observations(
            run_pending,
            &stack.expected.assessment_wait_step,
            1,
            Duration::from_secs(20),
        )
        .await;
    let pending_deadline = pending_before["deadlineAt"]
        .as_str()
        .expect("run_pending carries deadlineAt")
        .to_owned();
    assert_eq!(
        pending_inspect_1["waits"][0]["step"].as_str(),
        Some(stack.expected.assessment_wait_step.as_str())
    );
    // Advance once to prove repeated pending observations keep waiting.
    stack
        .coordinator
        .advance_wait_not_before(run_pending, &stack.expected.assessment_wait_step)
        .await;
    stack
        .coordinator
        .wait_for_wait_observations(
            run_pending,
            &stack.expected.assessment_wait_step,
            2,
            Duration::from_secs(20),
        )
        .await;
    // Expire ONLY wait-work-2 timeout_at for run_pending, never touching deadline_at.
    stack
        .coordinator
        .expire_wait_timeout_only(run_pending, &stack.expected.assessment_wait_step)
        .await;
    let status_pending = stack
        .coordinator
        .wait_for_state(run_pending, "finished", Duration::from_secs(30))
        .await;
    let inspect_pending = stack.coordinator.inspect(run_pending).await;
    assert_eq!(
        status_pending["deadlineAt"].as_str(),
        Some(pending_deadline.as_str())
    );
    assert_expected_duty(
        "still-pending",
        &status_pending,
        &inspect_pending,
        &stack.expected.assessment_pending_timeout,
    );
    assert_ne!(
        status_pending["outcome"].as_str(),
        Some(stack.expected.question_timeout.outcome.as_str()),
        "bounded assessment timeout must remain distinct from question timeout"
    );

    // Verify exact recorded selection/assessment query maps and zero Casework/arrangement work.
    assert_eq!(
        stack.services.recorded_selection_queries(),
        vec![
            query_map(&[("application", "app-incomplete-1")]),
            query_map(&[("application", "app-unserved-1")]),
            query_map(&[("application", "app-withheld-1")]),
            query_map(&[("application", "app-last-obs-1")]),
            query_map(&[("application", "app-still-pending-1")]),
        ]
    );
    let mut expected_assessments = vec![
        query_map(&[("route", "R41"), ("stop", "S1"), ("planRevision", "2")]),
        query_map(&[("route", "R42"), ("stop", "S2"), ("planRevision", "3")]),
    ];
    for _ in 0..obs_limit {
        expected_assessments.push(query_map(&[
            ("route", "R43"),
            ("stop", "S3"),
            ("planRevision", "4"),
        ]));
    }
    // 3 reads for app-still-pending-1: opening observation, second pending
    // observation, and the mandatory final authoritative read at wait expiry.
    for _ in 0..3 {
        expected_assessments.push(query_map(&[
            ("route", "R44"),
            ("stop", "S4"),
            ("planRevision", "5"),
        ]));
    }
    assert_eq!(
        stack.services.recorded_assessment_queries(),
        expected_assessments
    );
    assert!(
        stack.casework.supervisory_tasks(None).await.is_empty(),
        "selection and stop-assessment endings must create 0 Casework tasks"
    );
    assert!(
        stack.proxy.recorded_calls().is_empty(),
        "selection and stop-assessment endings must never contact Casework"
    );
    assert!(stack.services.recorded_arrangement_calls().is_empty());

    println!(
        "ASSESSMENT_PROOF_SUMMARY incomplete={} unserved={} withheld={} last_obs={} still_pending={}",
        status_incomplete["outcome"],
        status_unserved["outcome"],
        status_withheld["outcome"],
        status_last_obs["outcome"],
        status_pending["outcome"],
    );
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn served_branch_reaches_seat_review_with_zero_casework_requests() {
    let stack = LiveStack::start().await;
    stack.services.set_application(
        "app-served-1",
        selection("R11", "S7", "2", &digest('1')),
        "served",
        "arranged",
    );

    let run = stack
        .coordinator
        .admit_signed_event("evt-served-1", "app-served-1", 1)
        .await;
    let status = stack
        .coordinator
        .wait_for_state(run, "finished", Duration::from_secs(30))
        .await;
    assert_no_canary("served status", &status);

    let inspected = stack.coordinator.inspect(run).await;
    assert_no_canary("served inspection", &inspected);
    assert_expected_duty("served", &status, &inspected, &stack.expected.served);

    assert!(
        stack.casework.supervisory_tasks(None).await.is_empty(),
        "Served path must create zero Casework tasks across all offices"
    );
    assert!(
        stack.proxy.recorded_calls().is_empty(),
        "Served path must never contact Casework"
    );
    assert!(
        stack.services.recorded_arrangement_calls().is_empty(),
        "Served path must never invoke Check access arrangements"
    );
    assert_eq!(
        stack.services.recorded_selection_queries(),
        vec![query_map(&[("application", "app-served-1")])]
    );
    assert_eq!(
        stack.services.recorded_assessment_queries(),
        vec![query_map(&[
            ("route", "R11"),
            ("stop", "S7"),
            ("planRevision", "2"),
        ])]
    );

    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn conditional_branch_proves_retry_disclosure_validation_no_authority_natural_poll_downstream_use_and_same_seat_review(
) {
    let stack = LiveStack::start().await;
    let plan_digest_1 = digest('a');
    let plan_digest_2 = digest('b');

    // Static contract guarantees Arranged rejoins the exact same Seat review
    // ending proved by `served_branch_reaches_seat_review_with_zero_casework_requests`.
    assert_eq!(stack.expected.arranged, stack.expected.served);

    stack.services.set_application(
        "app-conditional-1",
        selection("R12", "S9", "3", &plan_digest_1),
        "conditional",
        "arranged",
    );
    stack.services.set_application(
        "app-conditional-2",
        selection("R14", "S4", "5", &plan_digest_2),
        "conditional",
        "refused",
    );

    // Visit 1: drop first create response AFTER real Casework commits.
    stack.proxy.arm_drop_first_create_response();
    let run_one = stack
        .coordinator
        .admit_signed_event("evt-cond-1", "app-conditional-1", 1)
        .await;
    let committed_request_id = stack
        .proxy
        .wait_for_dropped_create(Duration::from_secs(20))
        .await;
    let held = stack
        .coordinator
        .wait_for_state(run_one, "attention", Duration::from_secs(20))
        .await;
    assert_eq!(held["uncertain"], true);
    assert_eq!(stack.casework.supervisory_tasks(None).await.len(), 1);

    // Same-key retry replays the frozen request and opens the durable wait.
    stack
        .coordinator
        .retry_same(run_one, "response-lost", "office-answer-retry-1")
        .await;
    let (waiting, _) = stack
        .coordinator
        .wait_for_active_wait(
            run_one,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    assert_no_canary("waiting status", &waiting);

    let create_calls = stack.proxy.create_calls();
    assert_eq!(create_calls.len(), 2, "retry must resend create once");
    assert_eq!(
        create_calls[0].idempotency_key, create_calls[1].idempotency_key,
        "retry must preserve exact Idempotency-Key"
    );
    assert_eq!(
        create_calls[0].body, create_calls[1].body,
        "retry must resend exact frozen request body"
    );
    assert!(
        !String::from_utf8_lossy(&create_calls[0].body).contains(PRIVATE_CANARY),
        "raw Casework create request must never contain PRIVATE_CANARY"
    );

    // Chosen answering office receives 1 task despite retry; unchosen office
    // receives 0. Chosen answering office is independent of followUp.office.
    let chosen_queue = stack.expected.answering_office.as_str();
    let unchosen_queue = stack.expected.unchosen_office.as_str();
    let chosen_policy = stack.casework.policy_for_office(chosen_queue).clone();

    let chosen_tasks = stack.casework.supervisory_tasks(Some(chosen_queue)).await;
    assert_eq!(chosen_tasks.len(), 1);
    assert_eq!(chosen_tasks[0].request_id, committed_request_id);
    assert_eq!(chosen_tasks[0].state, SupervisoryReviewTaskState::Open);
    assert!(
        stack
            .casework
            .supervisory_tasks(Some(unchosen_queue))
            .await
            .is_empty(),
        "unchosen answering office {unchosen_queue:?} must receive 0 tasks"
    );

    // Separate real-client assertions on ReviewTask metadata vs disclosed context.
    let task = stack
        .casework
        .wait_for_open_task_in_queue(chosen_queue, "app-conditional-1", Duration::from_secs(15))
        .await;
    assert_eq!(task.request_id, committed_request_id);
    assert_eq!(task.queue, chosen_queue);
    assert_eq!(task.requester_reference, "app-conditional-1");
    assert_eq!(
        task.title.as_deref(),
        Some(stack.expected.question_title.as_str()),
        "Casework task must carry the exact authored question title"
    );
    assert_eq!(task.subject.source, CASEWORK_SOURCE_NAMESPACE);
    assert_eq!(task.subject.subject_type, "journey-plan");
    assert_eq!(task.subject.id, "app-conditional-1");
    assert_eq!(task.subject.version, "3");
    assert_eq!(task.subject.digest.as_str(), plan_digest_1.as_str());

    let unchosen_read_err = stack
        .casework
        .try_read_context(unchosen_queue, task.task_id)
        .await
        .expect_err("staff in unchosen office must not read chosen office task context");
    assert!(
        matches!(
            unchosen_read_err,
            CaseworkClientError::Problem {
                status: 403 | 404,
                ..
            }
        ),
        "expected 403/404 when unchosen office {unchosen_queue:?} reads context, got {unchosen_read_err:?}"
    );

    let context = stack
        .casework
        .read_context(chosen_queue, task.task_id)
        .await;
    assert_eq!(context.policy, chosen_policy);
    let snapshot = match &context.context {
        ReviewTaskContextData::Submitted { snapshot } => snapshot,
        other => panic!("expected submitted context snapshot, got {other:?}"),
    };
    assert_no_canary("Casework disclosed snapshot", snapshot);
    assert_eq!(
        *snapshot,
        json!({ "route": "R12", "stop": "S9", "planRevision": "3" }),
        "display snapshot must contain strictly route, stop, and planRevision"
    );

    // Incomplete/mismatched answers and Approve decision cannot advance Casework or Coordinator.
    let claimed = stack
        .casework
        .claim(chosen_queue, task.task_id, task.revision, "claim-cond-1")
        .await;
    for (label, invalid) in [
        (
            "missing-result",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: None,
            },
        ),
        (
            "empty-result",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({})),
            },
        ),
        (
            "invalid-arrangement-enum",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({ "arrangement": "unsupported-option" })),
            },
        ),
        (
            "extra-property",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({
                    "arrangement": "boarding-ramp",
                    "grantSeatAuthority": true
                })),
            },
        ),
        (
            "approve-decision-kind",
            DecisionKind::Approve {
                outcome: "approved".to_owned(),
                public_reason: None,
            },
        ),
    ] {
        let error = stack
            .casework
            .decide(
                chosen_queue,
                claimed.task_id,
                claimed.revision,
                &format!("invalid-{label}"),
                invalid,
            )
            .await
            .expect_err(&format!("Casework must refuse {label}"));
        assert!(
            matches!(
                error,
                CaseworkClientError::Problem {
                    status: 400 | 422,
                    code: CaseworkProblemCode::RequestInvalid
                        | CaseworkProblemCode::RequestUnprocessable,
                    ..
                }
            ),
            "expected structured validation refusal for {label}, got {error:?}"
        );
    }
    let still_held = stack.casework.task(chosen_queue, claimed.task_id).await;
    assert!(matches!(still_held.state, ReviewTaskState::Held { .. }));
    assert!(stack.services.recorded_arrangement_calls().is_empty());
    assert_eq!(stack.coordinator.status(run_one).await["state"], "running");

    // Valid answer labelled "Approved" settles as Answered (never Approved).
    // Proof boundary: Casework's staff task-grants endpoint returns 404 on
    // answer-only policies without eligible templates, so a hidden grant list
    // is unknown rather than proof of zero grants. Without direct Casework DB
    // reads, no-authority is established by the rejected Approve decision
    // above, Answered request/result settlement below, Coordinator refusal of
    // status=approved (in the correlation suite), and the declared follow-up.
    stack
        .casework
        .decide(
            chosen_queue,
            still_held.task_id,
            still_held.revision,
            "valid-approved-label-answer-1",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({ "arrangement": "boarding-ramp" })),
            },
        )
        .await
        .expect("valid structured answer succeeds");
    let decided_task = stack.casework.task(chosen_queue, still_held.task_id).await;
    assert!(
        matches!(decided_task.state, ReviewTaskState::Decided),
        "answered task must settle to Decided, got {:?}",
        decided_task.state
    );
    assert_eq!(
        stack
            .casework
            .review_request(committed_request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Answered,
        "an answer labelled Approved must settle the review request as Answered, never Approved"
    );
    let accepted = stack
        .casework
        .producer_accepted_for_request(committed_request_id, &task)
        .await;
    let settled = match stack.casework.review_result(&accepted).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available ReviewResult, got {other:?}"),
    };
    assert_eq!(settled.status, ReviewResultStatus::Answered);
    assert_eq!(settled.outcome.as_deref(), Some("approved"));
    assert_eq!(settled.request_id, committed_request_id);
    assert_eq!(settled.subject, task.subject);
    assert_eq!(settled.policy, chosen_policy);
    assert_eq!(
        settled.result,
        Some(json!({ "arrangement": "boarding-ramp" }))
    );

    // Natural autonomous polling past 60s resultCheckSeconds (NO SQL acceleration).
    let finished = stack
        .coordinator
        .wait_for_state(run_one, "finished", Duration::from_secs(90))
        .await;
    assert_no_canary("finished conditional status", &finished);
    let inspected = stack.coordinator.inspect(run_one).await;
    assert_no_canary("finished conditional inspection", &inspected);
    assert_expected_duty("arranged", &finished, &inspected, &stack.expected.arranged);
    assert_eq!(
        finished["outcome"].as_str(),
        Some(stack.expected.served.outcome.as_str()),
        "Conditional arranged path must rejoin the exact SAME Seat review outcome as Served"
    );

    let arrangements = stack.services.recorded_arrangement_calls();
    assert_eq!(arrangements.len(), 1);
    assert_eq!(
        arrangements[0].query,
        query_map(&[
            ("route", "R12"),
            ("stop", "S9"),
            ("planRevision", "3"),
            ("arrangement", "boarding-ramp"),
        ])
    );
    assert_eq!(arrangements[0].returned_state, "arranged");

    // Second eligible visit: creates a distinct second Casework request in the
    // chosen answering office, and refusal in Check access arrangements leaves
    // follow-up with the authored follow-up office.
    let run_two = stack
        .coordinator
        .admit_signed_event("evt-cond-2", "app-conditional-2", 1)
        .await;
    let task_two = stack
        .casework
        .wait_for_open_task_in_queue(chosen_queue, "app-conditional-2", Duration::from_secs(20))
        .await;
    assert_ne!(task_two.request_id, committed_request_id);
    assert_eq!(task_two.queue, chosen_queue);
    assert_eq!(task_two.requester_reference, "app-conditional-2");
    assert_eq!(
        task_two.title.as_deref(),
        Some(stack.expected.question_title.as_str()),
        "second visit task must carry the exact authored question title"
    );
    assert_eq!(task_two.subject.id, "app-conditional-2");
    assert_eq!(task_two.subject.version, "5");
    assert_eq!(task_two.subject.digest.as_str(), plan_digest_2.as_str());
    assert_eq!(
        stack
            .casework
            .supervisory_tasks(Some(chosen_queue))
            .await
            .len(),
        2
    );
    assert!(stack
        .casework
        .supervisory_tasks(Some(unchosen_queue))
        .await
        .is_empty());

    // Wait until visit 2's opening observation has quiesced before answering
    // and advancing only visit 2's not_before (visit 1 already proved natural
    // 60s polling).
    stack
        .coordinator
        .wait_for_active_wait(
            run_two,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;

    let claimed_two = stack
        .casework
        .claim(
            chosen_queue,
            task_two.task_id,
            task_two.revision,
            "claim-cond-2",
        )
        .await;
    stack
        .casework
        .decide(
            chosen_queue,
            claimed_two.task_id,
            claimed_two.revision,
            "valid-answer-2",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({ "arrangement": "escort" })),
            },
        )
        .await
        .expect("second visit answer succeeds");

    stack
        .coordinator
        .advance_wait_not_before(run_two, &stack.expected.question_wait_step)
        .await;
    let finished_two = stack
        .coordinator
        .wait_for_state(run_two, "finished", Duration::from_secs(30))
        .await;
    let inspected_two = stack.coordinator.inspect(run_two).await;
    assert_expected_duty(
        "refused",
        &finished_two,
        &inspected_two,
        &stack.expected.refused,
    );
    assert_ne!(
        finished_two["outcome"].as_str(),
        Some(stack.expected.served.outcome.as_str())
    );

    assert_eq!(
        stack.services.recorded_selection_queries(),
        vec![
            query_map(&[("application", "app-conditional-1")]),
            query_map(&[("application", "app-conditional-2")]),
        ]
    );
    assert_eq!(
        stack.services.recorded_assessment_queries(),
        vec![
            query_map(&[("route", "R12"), ("stop", "S9"), ("planRevision", "3")]),
            query_map(&[("route", "R14"), ("stop", "S4"), ("planRevision", "5")]),
        ]
    );
    let arrangements_all = stack.services.recorded_arrangement_calls();
    assert_eq!(arrangements_all.len(), 2);
    assert_eq!(
        arrangements_all[1].query,
        query_map(&[
            ("route", "R14"),
            ("stop", "S4"),
            ("planRevision", "5"),
            ("arrangement", "escort"),
        ])
    );
    assert_eq!(arrangements_all[1].returned_state, "refused");

    println!(
        "CONDITIONAL_PROOF_SUMMARY served={} arranged={} refused={}",
        stack.expected.served.outcome, finished["outcome"], finished_two["outcome"]
    );
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn correlation_and_answer_mismatches_refuse_to_advance() {
    let stack = LiveStack::start().await;
    let cases = [
        (
            "wrong-request-id",
            ResultTamper::WrongRequestId,
            "attention",
        ),
        (
            "wrong-subject-id",
            ResultTamper::WrongSubjectId,
            "attention",
        ),
        (
            "wrong-subject-version-plan-revision",
            ResultTamper::WrongSubjectVersion,
            "attention",
        ),
        (
            "wrong-subject-digest-plan-digest",
            ResultTamper::WrongSubjectDigest,
            "attention",
        ),
        ("wrong-policy-id", ResultTamper::WrongPolicyId, "attention"),
        (
            "wrong-policy-digest",
            ResultTamper::WrongPolicyDigest,
            "attention",
        ),
        (
            "wrong-submission-digest",
            ResultTamper::WrongSubmissionDigest,
            "attention",
        ),
        (
            "missing-structured-arrangement",
            ResultTamper::MissingStructuredAnswerField,
            "failed",
        ),
        (
            "invalid-arrangement-enum",
            ResultTamper::InvalidArrangementEnum,
            "failed",
        ),
        (
            "wrong-status-approved",
            ResultTamper::WrongAnswerStatusApproved,
            "failed",
        ),
        (
            "answered-missing-outcome",
            ResultTamper::AnsweredMissingOutcome,
            "attention",
        ),
        (
            "undeclared-outcome",
            ResultTamper::UndeclaredOutcome,
            "failed",
        ),
    ];

    let chosen_queue = stack.expected.answering_office.as_str();
    for (index, (label, tamper, expected_state)) in cases.into_iter().enumerate() {
        let app_id = format!("app-tamper-{index}");
        stack.services.set_application(
            &app_id,
            selection("R20", &format!("S{}", index + 1), "4", &digest('c')),
            "conditional",
            "arranged",
        );
        stack.proxy.set_result_tamper(ResultTamper::None);
        let run = stack
            .coordinator
            .admit_signed_event(&format!("evt-tamper-{index}"), &app_id, 1)
            .await;
        let task = stack
            .casework
            .wait_for_open_task_in_queue(chosen_queue, &app_id, Duration::from_secs(20))
            .await;
        assert_eq!(
            task.title.as_deref(),
            Some(stack.expected.question_title.as_str())
        );
        stack
            .coordinator
            .wait_for_active_wait(
                run,
                &stack.expected.question_wait_step,
                Duration::from_secs(20),
            )
            .await;
        let claimed = stack
            .casework
            .claim(
                chosen_queue,
                task.task_id,
                task.revision,
                &format!("claim-tamper-{index}"),
            )
            .await;
        stack.proxy.set_result_tamper(tamper);
        stack
            .casework
            .decide(
                chosen_queue,
                claimed.task_id,
                claimed.revision,
                &format!("answer-tamper-{index}"),
                DecisionKind::Answer {
                    outcome: "approved".to_owned(),
                    reason: None,
                    public_reason: None,
                    result: Some(json!({ "arrangement": "boarding-ramp" })),
                },
            )
            .await
            .expect("real Casework answer succeeds before proxy tamper");

        // Timing acceleration: advance only this run's question wait read floor.
        stack
            .coordinator
            .advance_wait_not_before(run, &stack.expected.question_wait_step)
            .await;
        let stopped = stack
            .coordinator
            .wait_for_state(run, expected_state, Duration::from_secs(30))
            .await;
        assert_eq!(
            stopped["state"], expected_state,
            "case {label} must stop in {expected_state}, got {stopped}"
        );
        assert!(
            stopped["failureCode"]
                .as_str()
                .is_some_and(|code| !code.is_empty()),
            "case {label} must record a failureCode, got {stopped}"
        );
        assert!(stopped["outcome"].is_null());
    }
    stack.proxy.set_result_tamper(ResultTamper::None);
    assert!(
        stack.services.recorded_arrangement_calls().is_empty(),
        "no correlation or answer mismatch may invoke Check access arrangements"
    );

    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn restart_preserves_deadline_and_timeout_is_distinct_from_closed_without_answer() {
    let mut stack = LiveStack::start().await;
    stack.services.set_application(
        "app-timeout-1",
        selection("R33", "S2", "7", &digest('d')),
        "conditional",
        "arranged",
    );
    stack.services.set_application(
        "app-closed-1",
        selection("R34", "S8", "9", &digest('e')),
        "conditional",
        "arranged",
    );
    stack.services.set_application(
        "app-not-suitable-1",
        selection("R35", "S6", "11", &digest('f')),
        "conditional",
        "arranged",
    );

    // Part A: OS process restart preserves original deadlineAt + wait timeoutAt,
    // and wait expiry leaves named follow-up WITHOUT cancelling the Casework
    // request in the chosen answering office.
    let chosen_queue = stack.expected.answering_office.clone();
    let unchosen_queue = stack.expected.unchosen_office.clone();
    let run_timeout = stack
        .coordinator
        .admit_signed_event("evt-timeout-1", "app-timeout-1", 1)
        .await;
    let task_timeout = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-timeout-1", Duration::from_secs(20))
        .await;
    assert_eq!(
        task_timeout.title.as_deref(),
        Some(stack.expected.question_title.as_str())
    );
    assert!(stack
        .casework
        .supervisory_tasks(Some(&unchosen_queue))
        .await
        .is_empty());
    let (before_restart, before_inspect) = stack
        .coordinator
        .wait_for_active_wait(
            run_timeout,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let original_deadline = before_restart["deadlineAt"]
        .as_str()
        .expect("run carries deadlineAt")
        .to_owned();
    let original_wait_timeout = before_inspect["waits"][0]["timeoutAt"]
        .as_str()
        .expect("wait carries timeoutAt")
        .to_owned();

    stack.coordinator.stop_process();
    tokio::time::sleep(Duration::from_secs(2)).await;
    stack.coordinator.restart_process().await;

    let after_restart = stack.coordinator.status(run_timeout).await;
    let after_inspect = stack.coordinator.inspect(run_timeout).await;
    assert_eq!(
        after_restart["deadlineAt"].as_str(),
        Some(original_deadline.as_str()),
        "restart must preserve exact original run deadline"
    );
    assert_eq!(
        after_inspect["waits"][0]["timeoutAt"].as_str(),
        Some(original_wait_timeout.as_str()),
        "restart must preserve exact original wait timeout"
    );
    assert_eq!(stack.casework.supervisory_tasks(None).await.len(), 1);

    // Timing acceleration: expire ONLY wait-work-3 timeout_at and not_before
    // for run_timeout, leaving runs.deadline_at untouched.
    stack
        .coordinator
        .expire_wait_timeout_only(run_timeout, &stack.expected.question_wait_step)
        .await;
    let timed_out = stack
        .coordinator
        .wait_for_state(run_timeout, "finished", Duration::from_secs(30))
        .await;
    assert_eq!(
        timed_out["deadlineAt"].as_str(),
        Some(original_deadline.as_str())
    );
    let timeout_inspect = stack.coordinator.inspect(run_timeout).await;
    assert_expected_duty(
        "question-timeout",
        &timed_out,
        &timeout_inspect,
        &stack.expected.question_timeout,
    );
    assert_ne!(
        timed_out["outcome"].as_str(),
        Some(stack.expected.assessment_pending_timeout.outcome.as_str()),
        "question timeout must stay distinct from bounded stop-assessment timeout"
    );
    assert!(timeout_inspect["followUp"]["resolvedAt"].is_null());

    let office_queue = stack
        .coordinator
        .list_by_office(&stack.expected.question_timeout.office)
        .await;
    assert!(office_queue["runs"].as_array().is_some_and(|runs| runs
        .iter()
        .any(|item| item["runId"] == run_timeout.to_string())));

    assert_eq!(
        stack.proxy.cancel_call_count(),
        0,
        "Coordinator wait expiry must NEVER call Casework cancel"
    );
    assert_eq!(
        stack
            .casework
            .review_request(task_timeout.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Reviewing
    );
    let timeout_sup = stack
        .casework
        .supervisory_tasks(Some(&chosen_queue))
        .await
        .into_iter()
        .find(|task| task.request_id == task_timeout.request_id)
        .expect("timed-out task remains visible in Casework");
    assert_eq!(timeout_sup.state, SupervisoryReviewTaskState::Open);

    // Part B: Casework closing a request without an answer produces a distinct
    // outcome from timeout expiry and leaves Casework Cancelled.
    let run_closed = stack
        .coordinator
        .admit_signed_event("evt-closed-1", "app-closed-1", 1)
        .await;
    let task_closed = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-closed-1", Duration::from_secs(20))
        .await;
    assert_eq!(
        task_closed.title.as_deref(),
        Some(stack.expected.question_title.as_str())
    );
    stack
        .coordinator
        .wait_for_active_wait(
            run_closed,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let accepted_closed = stack
        .casework
        .producer_accepted_for_request(task_closed.request_id, &task_closed)
        .await;
    stack
        .casework
        .cancel_request(
            &accepted_closed,
            "closed-without-answer-in-casework",
            "cancel-closed-1",
        )
        .await;
    assert_eq!(
        stack
            .casework
            .review_request(task_closed.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Cancelled
    );

    // Timing acceleration: advance only run_closed's question wait read floor.
    stack
        .coordinator
        .advance_wait_not_before(run_closed, &stack.expected.question_wait_step)
        .await;
    let closed_finished = stack
        .coordinator
        .wait_for_state(run_closed, "finished", Duration::from_secs(30))
        .await;
    assert_ne!(
        closed_finished["outcome"], timed_out["outcome"],
        "closed-without-answer must be distinct from timeout expiry"
    );
    let closed_inspect = stack.coordinator.inspect(run_closed).await;
    assert_expected_duty(
        "closed-without-answer",
        &closed_finished,
        &closed_inspect,
        &stack.expected.closed_without_answer,
    );

    // Part C: Real Not suitable answer settles Casework as Answered (distinct
    // from Cancelled), never calls Check access arrangements, has separate end
    // duties from cancellation in the starter control, and honors an authored
    // rejoin in a supplied candidate.
    let run_not_suitable = stack
        .coordinator
        .admit_signed_event("evt-not-suitable-1", "app-not-suitable-1", 1)
        .await;
    let task_not_suitable = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-not-suitable-1", Duration::from_secs(20))
        .await;
    assert_eq!(
        task_not_suitable.title.as_deref(),
        Some(stack.expected.question_title.as_str())
    );
    stack
        .coordinator
        .wait_for_active_wait(
            run_not_suitable,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_ns = stack
        .casework
        .claim(
            &chosen_queue,
            task_not_suitable.task_id,
            task_not_suitable.revision,
            "claim-not-suitable-1",
        )
        .await;
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_ns.task_id,
            claimed_ns.revision,
            "answer-not-suitable-1",
            DecisionKind::Answer {
                outcome: "not-suitable".to_owned(),
                reason: None,
                public_reason: None,
                result: None,
            },
        )
        .await
        .expect("valid Not suitable answer succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_not_suitable.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Answered,
        "Not suitable answer must settle Casework as Answered, distinct from Cancelled"
    );
    let accepted_ns = stack
        .casework
        .producer_accepted_for_request(task_not_suitable.request_id, &task_not_suitable)
        .await;
    let settled_ns = match stack.casework.review_result(&accepted_ns).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available Not suitable ReviewResult, got {other:?}"),
    };
    assert_eq!(settled_ns.status, ReviewResultStatus::Answered);
    assert_eq!(settled_ns.outcome.as_deref(), Some("not-suitable"));
    assert_eq!(settled_ns.result, None);

    stack
        .coordinator
        .advance_wait_not_before(run_not_suitable, &stack.expected.question_wait_step)
        .await;
    let ns_finished = stack
        .coordinator
        .wait_for_state(run_not_suitable, "finished", Duration::from_secs(30))
        .await;
    let ns_inspect = stack.coordinator.inspect(run_not_suitable).await;
    assert_expected_duty(
        "not-suitable",
        &ns_finished,
        &ns_inspect,
        &stack.expected.not_suitable,
    );
    assert_ne!(
        ns_finished["outcome"], timed_out["outcome"],
        "Not suitable answer must be distinct from timeout expiry"
    );
    if stack.expected.is_starter_control {
        assert_ne!(
            ns_finished["outcome"], closed_finished["outcome"],
            "starter control must separate Not suitable from closed-without-answer"
        );
        assert_ne!(
            ns_inspect["followUp"]["work"], closed_inspect["followUp"]["work"],
            "starter control must declare separate end duties for Not suitable and closed-without-answer"
        );
    }
    assert!(
        stack.services.recorded_arrangement_calls().is_empty(),
        "timeout, closed-without-answer, and Not suitable must never call Check access arrangements"
    );

    println!(
        "LIFECYCLE_PROOF_SUMMARY timeout={} closed={} not_suitable={}",
        timed_out["outcome"], closed_finished["outcome"], ns_finished["outcome"]
    );
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn regional_access_answering_office_proves_selected_queue_policy_and_separate_follow_up_offices(
) {
    let stack = LiveStack::start_project(AuthoredProject::promote_starter_for_office(
        "regional-access",
    ))
    .await;
    assert_eq!(stack.expected.answering_office, "regional-access");
    assert_eq!(stack.expected.unchosen_office, "accessibility");
    assert_eq!(stack.expected.question_timeout.office, "accessibility");
    assert_eq!(stack.expected.closed_without_answer.office, "transport");

    let chosen_queue = stack.expected.answering_office.as_str();
    let unchosen_queue = stack.expected.unchosen_office.as_str();
    let regional_policy = stack.casework.policy_for_office(chosen_queue).clone();

    stack.services.set_application(
        "app-regional-arranged-1",
        selection("R51", "S1", "2", &digest('7')),
        "conditional",
        "arranged",
    );
    stack.services.set_application(
        "app-regional-timeout-1",
        selection("R52", "S2", "3", &digest('8')),
        "conditional",
        "arranged",
    );
    stack.services.set_application(
        "app-regional-closed-1",
        selection("R53", "S3", "4", &digest('9')),
        "conditional",
        "arranged",
    );

    // Run A: Question goes to regional-access under regional-access-opinion;
    // accessibility receives 0 tasks and cannot read context; authorized
    // regional-access response rejoins Seat review (placements).
    let run_arranged = stack
        .coordinator
        .admit_signed_event("evt-regional-arranged-1", "app-regional-arranged-1", 1)
        .await;
    let task_arranged = stack
        .casework
        .wait_for_open_task_in_queue(
            chosen_queue,
            "app-regional-arranged-1",
            Duration::from_secs(20),
        )
        .await;
    assert_eq!(task_arranged.queue, "regional-access");
    assert_eq!(
        task_arranged.title.as_deref(),
        Some(stack.expected.question_title.as_str())
    );
    assert_eq!(
        stack
            .casework
            .supervisory_tasks(Some(chosen_queue))
            .await
            .len(),
        1
    );
    assert!(
        stack
            .casework
            .supervisory_tasks(Some(unchosen_queue))
            .await
            .is_empty(),
        "accessibility queue must receive 0 tasks when regional-access is chosen"
    );

    let unchosen_err = stack
        .casework
        .try_read_context(unchosen_queue, task_arranged.task_id)
        .await
        .expect_err("accessibility staff must not read regional-access task context");
    assert!(matches!(
        unchosen_err,
        CaseworkClientError::Problem {
            status: 403 | 404,
            ..
        }
    ));

    let context = stack
        .casework
        .read_context(chosen_queue, task_arranged.task_id)
        .await;
    assert_eq!(context.policy, regional_policy);
    let snapshot = match &context.context {
        ReviewTaskContextData::Submitted { snapshot } => snapshot,
        other => panic!("expected submitted context snapshot, got {other:?}"),
    };
    assert_no_canary("regional-access snapshot", snapshot);
    assert_eq!(
        *snapshot,
        json!({ "route": "R51", "stop": "S1", "planRevision": "2" })
    );

    stack
        .coordinator
        .wait_for_active_wait(
            run_arranged,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed = stack
        .casework
        .claim(
            chosen_queue,
            task_arranged.task_id,
            task_arranged.revision,
            "claim-regional-1",
        )
        .await;
    stack
        .casework
        .decide(
            chosen_queue,
            claimed.task_id,
            claimed.revision,
            "answer-regional-1",
            DecisionKind::Answer {
                outcome: "approved".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({ "arrangement": "boarding-ramp" })),
            },
        )
        .await
        .expect("regional-access authorized answer succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_arranged.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Answered
    );
    let accepted = stack
        .casework
        .producer_accepted_for_request(task_arranged.request_id, &task_arranged)
        .await;
    let settled = match stack.casework.review_result(&accepted).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available ReviewResult, got {other:?}"),
    };
    assert_eq!(settled.status, ReviewResultStatus::Answered);
    assert_eq!(settled.policy, regional_policy);

    stack
        .coordinator
        .advance_wait_not_before(run_arranged, &stack.expected.question_wait_step)
        .await;
    let finished_arranged = stack
        .coordinator
        .wait_for_state(run_arranged, "finished", Duration::from_secs(30))
        .await;
    let inspect_arranged = stack.coordinator.inspect(run_arranged).await;
    assert_expected_duty(
        "regional-arranged",
        &finished_arranged,
        &inspect_arranged,
        &stack.expected.arranged,
    );
    let arrangements = stack.services.recorded_arrangement_calls();
    assert_eq!(arrangements.len(), 1);
    assert_eq!(
        arrangements[0].query,
        query_map(&[
            ("route", "R51"),
            ("stop", "S1"),
            ("planRevision", "2"),
            ("arrangement", "boarding-ramp"),
        ])
    );

    // Run B: Timeout leaves follow-up with accessibility while the open task
    // stays in regional-access with 0 Casework cancel calls.
    let run_timeout = stack
        .coordinator
        .admit_signed_event("evt-regional-timeout-1", "app-regional-timeout-1", 1)
        .await;
    let task_timeout = stack
        .casework
        .wait_for_open_task_in_queue(
            chosen_queue,
            "app-regional-timeout-1",
            Duration::from_secs(20),
        )
        .await;
    assert_eq!(task_timeout.queue, "regional-access");
    assert!(stack
        .casework
        .supervisory_tasks(Some(unchosen_queue))
        .await
        .is_empty());
    stack
        .coordinator
        .wait_for_active_wait(
            run_timeout,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    stack
        .coordinator
        .expire_wait_timeout_only(run_timeout, &stack.expected.question_wait_step)
        .await;
    let finished_timeout = stack
        .coordinator
        .wait_for_state(run_timeout, "finished", Duration::from_secs(30))
        .await;
    let inspect_timeout = stack.coordinator.inspect(run_timeout).await;
    assert_expected_duty(
        "regional-timeout",
        &finished_timeout,
        &inspect_timeout,
        &stack.expected.question_timeout,
    );
    let timeout_office_runs = stack
        .coordinator
        .list_by_office(&stack.expected.question_timeout.office)
        .await;
    assert!(timeout_office_runs["runs"]
        .as_array()
        .is_some_and(|runs| runs
            .iter()
            .any(|item| item["runId"] == run_timeout.to_string())));
    assert_eq!(stack.proxy.cancel_call_count(), 0);
    assert_eq!(
        stack
            .casework
            .review_request(task_timeout.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Reviewing
    );
    let still_open_regional = stack
        .casework
        .supervisory_tasks(Some(chosen_queue))
        .await
        .into_iter()
        .find(|item| item.request_id == task_timeout.request_id)
        .expect("timed-out regional-access task remains open");
    assert_eq!(still_open_regional.state, SupervisoryReviewTaskState::Open);

    // Run C: Closure without answer leaves follow-up with transport while
    // Casework request in regional-access is Cancelled.
    let run_closed = stack
        .coordinator
        .admit_signed_event("evt-regional-closed-1", "app-regional-closed-1", 1)
        .await;
    let task_closed = stack
        .casework
        .wait_for_open_task_in_queue(
            chosen_queue,
            "app-regional-closed-1",
            Duration::from_secs(20),
        )
        .await;
    assert_eq!(task_closed.queue, "regional-access");
    assert!(stack
        .casework
        .supervisory_tasks(Some(unchosen_queue))
        .await
        .is_empty());
    stack
        .coordinator
        .wait_for_active_wait(
            run_closed,
            &stack.expected.question_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let accepted_closed = stack
        .casework
        .producer_accepted_for_request(task_closed.request_id, &task_closed)
        .await;
    stack
        .casework
        .cancel_request(
            &accepted_closed,
            "closed-in-regional-access",
            "cancel-reg-1",
        )
        .await;
    assert_eq!(
        stack
            .casework
            .review_request(task_closed.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Cancelled
    );
    stack
        .coordinator
        .advance_wait_not_before(run_closed, &stack.expected.question_wait_step)
        .await;
    let finished_closed = stack
        .coordinator
        .wait_for_state(run_closed, "finished", Duration::from_secs(30))
        .await;
    let inspect_closed = stack.coordinator.inspect(run_closed).await;
    assert_expected_duty(
        "regional-closed",
        &finished_closed,
        &inspect_closed,
        &stack.expected.closed_without_answer,
    );
    assert_ne!(finished_closed["outcome"], finished_timeout["outcome"]);

    println!(
        "REGIONAL_OFFICE_PROOF_SUMMARY answering={} arranged={} timeout={}({}) closed={}({})",
        chosen_queue,
        finished_arranged["outcome"],
        finished_timeout["outcome"],
        stack.expected.question_timeout.office,
        finished_closed["outcome"],
        stack.expected.closed_without_answer.office,
    );
    stack.stop().await;
}

/// Live stack for the `ask-for-decision` tests. By default promotes from
/// `products/coordinator/starters/officer-decision`; set
/// `COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR` to run against a supplied
/// checked decision project (for example a Studio export).
struct DecisionStack {
    issuer: LocalDistrictIssuer,
    casework: NativeCasework,
    proxy: CaseworkProxy,
    fee: office_answer::decision::FeeService,
    coordinator: NativeCoordinator,
    expected: office_answer::decision::DecisionExpectedOutcomes,
    _project: office_answer::decision::AuthoredDecisionProject,
}

impl DecisionStack {
    async fn start() -> Self {
        Self::start_project(office_answer::decision::AuthoredDecisionProject::load()).await
    }

    async fn start_project(project: office_answer::decision::AuthoredDecisionProject) -> Self {
        use office_answer::decision::{FeeService, DECISION_CASEWORK_PROFILE, PERMITS_ISSUER};

        let _ = require_distinct_databases();
        let issuer = LocalDistrictIssuer::start_for_issuer(PERMITS_ISSUER).await;
        let casework = NativeCasework::start_with_profile(&issuer, DECISION_CASEWORK_PROFILE).await;
        let proxy = CaseworkProxy::start(casework.origin.clone()).await;
        let fee = FeeService::start().await;
        let expected = project.expected_outcomes();
        let spec = project.coordinator_spec(&fee.origin, &proxy.origin, &issuer);
        let coordinator = NativeCoordinator::start(&issuer, spec).await;
        println!(
            "OFFICE_DECISION_RUNTIME source={} workflow={} decidingOffice={} packageDigest={}",
            project.source_label,
            coordinator.workflow_id,
            expected.deciding_office,
            coordinator.package_digest
        );
        Self {
            issuer,
            casework,
            proxy,
            fee,
            coordinator,
            expected,
            _project: project,
        }
    }

    async fn stop(self) {
        drop(self.coordinator);
        drop(self.fee);
        drop(self.proxy);
        drop(self.casework);
        self.issuer.stop().await;
    }
}

fn decision_event_data(
    version: &str,
    content_digest: &str,
    activity: &str,
    location: &str,
) -> Value {
    json!({
        "version": version,
        "contentDigest": content_digest,
        "activity": activity,
        "location": location,
        "privateNote": PRIVATE_CANARY,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn decision_approval_refusal_correction_and_wrong_office_isolation() {
    use office_answer::decision::PERMITS_SOURCE_NAMESPACE;

    let stack = DecisionStack::start().await;
    let chosen_queue = stack.expected.deciding_office.clone();
    let unchosen_queue = stack.expected.unchosen_office.clone();
    let chosen_policy = stack.casework.policy_for_office(&chosen_queue).clone();

    // Visit 1: Approve ("grant") + fee paid, proving retry idempotency,
    // strict disclosure, wrong-office isolation, Casework approval-policy
    // enforcement, status-based routing, and exact downstream fee query.
    let digest_paid = digest('a');
    stack.fee.set_fee_state("app-dec-paid-1", "paid");
    stack.proxy.arm_drop_first_create_response();
    let run_paid = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-paid-1",
            "app-dec-paid-1",
            1,
            decision_event_data("1", &digest_paid, "street-market", "harbour-square"),
        )
        .await;
    let committed_request_id = stack
        .proxy
        .wait_for_dropped_create(Duration::from_secs(20))
        .await;
    let held = stack
        .coordinator
        .wait_for_state(run_paid, "attention", Duration::from_secs(20))
        .await;
    assert_eq!(held["uncertain"], true);
    assert_eq!(stack.casework.supervisory_tasks(None).await.len(), 1);

    stack
        .coordinator
        .retry_same(run_paid, "response-lost", "decision-retry-1")
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_paid,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;

    let create_calls = stack.proxy.create_calls();
    assert_eq!(create_calls.len(), 2, "retry must resend create once");
    assert_eq!(
        create_calls[0].idempotency_key, create_calls[1].idempotency_key,
        "retry must preserve exact Idempotency-Key"
    );
    assert_eq!(
        create_calls[0].body, create_calls[1].body,
        "retry must resend exact frozen request body"
    );
    assert!(
        !String::from_utf8_lossy(&create_calls[0].body).contains(PRIVATE_CANARY),
        "raw Casework create request must never disclose private event fields"
    );

    assert_eq!(
        stack
            .casework
            .supervisory_tasks(Some(&chosen_queue))
            .await
            .len(),
        1
    );
    assert!(
        stack
            .casework
            .supervisory_tasks(Some(&unchosen_queue))
            .await
            .is_empty(),
        "unchosen office {unchosen_queue:?} must receive 0 tasks"
    );

    let task_paid = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-paid-1", Duration::from_secs(15))
        .await;
    assert_eq!(task_paid.request_id, committed_request_id);
    assert_eq!(task_paid.queue, chosen_queue);
    assert_eq!(task_paid.requester_reference, "app-dec-paid-1");
    assert_eq!(
        task_paid.title.as_deref(),
        Some(stack.expected.review_title.as_str())
    );
    assert_eq!(task_paid.subject.source, PERMITS_SOURCE_NAMESPACE);
    assert_eq!(task_paid.subject.subject_type, "permit-application");
    assert_eq!(task_paid.subject.id, "app-dec-paid-1");
    assert_eq!(task_paid.subject.version, "1");
    assert_eq!(task_paid.subject.digest.as_str(), digest_paid.as_str());

    let wrong_office_err = stack
        .casework
        .try_read_context(&unchosen_queue, task_paid.task_id)
        .await
        .expect_err("staff in unchosen office must not read chosen office decision task context");
    assert!(
        matches!(
            wrong_office_err,
            CaseworkClientError::Problem {
                status: 403 | 404,
                ..
            }
        ),
        "expected 403/404 for wrong-office context read, got {wrong_office_err:?}"
    );

    let context_paid = stack
        .casework
        .read_context(&chosen_queue, task_paid.task_id)
        .await;
    assert_eq!(context_paid.policy, chosen_policy);
    let snapshot_paid = match &context_paid.context {
        ReviewTaskContextData::Submitted { snapshot } => snapshot,
        other => panic!("expected submitted decision context snapshot, got {other:?}"),
    };
    assert_no_canary("Casework decision snapshot", snapshot_paid);
    assert_eq!(
        *snapshot_paid,
        json!({ "activity": "street-market", "location": "harbour-square" }),
        "disclosed decision snapshot must contain strictly activity and location"
    );

    let claimed_paid = stack
        .casework
        .claim(
            &chosen_queue,
            task_paid.task_id,
            task_paid.revision,
            "claim-dec-paid-1",
        )
        .await;

    // Real Casework approval policy must refuse opinion answers, missing
    // required reasons on refuse/amend, and disallowed public reasons on grant.
    for (label, invalid_decision) in [
        (
            "opinion-answer-on-approval-policy",
            DecisionKind::Answer {
                outcome: "grant".to_owned(),
                reason: None,
                public_reason: None,
                result: Some(json!({ "ok": true })),
            },
        ),
        (
            "refuse-without-required-reason",
            DecisionKind::Reject {
                outcome: "refuse".to_owned(),
                reason: None,
                public_reason: None,
                result: None,
            },
        ),
        (
            "amend-without-required-reason",
            DecisionKind::ChangesRequested {
                outcome: "amend".to_owned(),
                reason: None,
                public_reason: None,
                result: None,
            },
        ),
        (
            "grant-with-disallowed-public-reason",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: Some("Disallowed public rationale".to_owned()),
            },
        ),
    ] {
        let err = stack
            .casework
            .decide(
                &chosen_queue,
                claimed_paid.task_id,
                claimed_paid.revision,
                &format!("invalid-dec-{label}"),
                invalid_decision,
            )
            .await
            .expect_err("real Casework approval policy must refuse invalid decision");
        assert!(
            matches!(
                err,
                CaseworkClientError::Problem {
                    status: 400 | 422,
                    ..
                }
            ),
            "case {label} expected 400/422 from Casework, got {err:?}"
        );
    }
    assert_eq!(
        stack
            .casework
            .review_request(task_paid.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Reviewing
    );
    let still_held = stack
        .casework
        .task(&chosen_queue, claimed_paid.task_id)
        .await;
    assert!(
        matches!(still_held.state, ReviewTaskState::Held { .. }),
        "claimed task must remain Held after refused decisions, got {:?}",
        still_held.state
    );
    assert_eq!(stack.fee.attempt_count(), 0);
    assert!(stack.fee.recorded_fee_queries().is_empty());
    assert_eq!(stack.coordinator.status(run_paid).await["state"], "running");

    // Explicitly authorized staffed approval ("grant") settles as Approved.
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_paid.task_id,
            claimed_paid.revision,
            "approve-dec-paid-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("authorized staffed approval succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_paid.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Approved
    );
    let accepted_paid = stack
        .casework
        .producer_accepted_for_request(task_paid.request_id, &task_paid)
        .await;
    let settled_paid = match stack.casework.review_result(&accepted_paid).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available approved ReviewResult, got {other:?}"),
    };
    assert_eq!(settled_paid.status, ReviewResultStatus::Approved);
    assert_eq!(settled_paid.outcome.as_deref(), Some("grant"));
    assert_eq!(settled_paid.result, None);
    assert_eq!(settled_paid.policy, chosen_policy);

    // Timing acceleration: advance only this run's wait read floor.
    stack
        .coordinator
        .advance_wait_not_before(run_paid, &stack.expected.decision_wait_step)
        .await;
    let finished_paid = stack
        .coordinator
        .wait_for_state(run_paid, "finished", Duration::from_secs(30))
        .await;
    assert_no_canary("decision paid status", &finished_paid);
    let inspect_paid = stack.coordinator.inspect(run_paid).await;
    assert_no_canary("decision paid inspect", &inspect_paid);
    assert_expected_duty(
        "decision-paid",
        &finished_paid,
        &inspect_paid,
        &stack.expected.paid,
    );
    assert_eq!(
        stack.fee.attempt_count(),
        1,
        "paid approval must send exactly one fee request"
    );
    assert_eq!(
        stack.fee.recorded_fee_queries(),
        vec![query_map(&[("application", "app-dec-paid-1")])]
    );

    // Visit 2: Approve ("grant") + fee unpaid -> unpaid follow-up office.
    stack.fee.set_fee_state("app-dec-unpaid-1", "unpaid");
    let run_unpaid = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-unpaid-1",
            "app-dec-unpaid-1",
            1,
            decision_event_data("2", &digest('b'), "food-stall", "north-pier"),
        )
        .await;
    let task_unpaid = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-unpaid-1", Duration::from_secs(20))
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_unpaid,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_unpaid = stack
        .casework
        .claim(
            &chosen_queue,
            task_unpaid.task_id,
            task_unpaid.revision,
            "claim-dec-unpaid-1",
        )
        .await;
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_unpaid.task_id,
            claimed_unpaid.revision,
            "approve-dec-unpaid-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("second staffed approval succeeds");
    stack
        .coordinator
        .advance_wait_not_before(run_unpaid, &stack.expected.decision_wait_step)
        .await;
    let finished_unpaid = stack
        .coordinator
        .wait_for_state(run_unpaid, "finished", Duration::from_secs(30))
        .await;
    let inspect_unpaid = stack.coordinator.inspect(run_unpaid).await;
    assert_expected_duty(
        "decision-unpaid",
        &finished_unpaid,
        &inspect_unpaid,
        &stack.expected.unpaid,
    );
    assert_eq!(
        stack.fee.attempt_count(),
        2,
        "paid and unpaid approvals must send two total fee requests"
    );
    assert_eq!(
        stack.fee.recorded_fee_queries(),
        vec![
            query_map(&[("application", "app-dec-paid-1")]),
            query_map(&[("application", "app-dec-unpaid-1")]),
        ]
    );

    // Visit 3: Refusal ("refuse" with required reason) -> rejected ending, 0 fee calls.
    let run_refuse = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-refuse-1",
            "app-dec-refuse-1",
            1,
            decision_event_data("3", &digest('c'), "late-concert", "old-town"),
        )
        .await;
    let task_refuse = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-refuse-1", Duration::from_secs(20))
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_refuse,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_refuse = stack
        .casework
        .claim(
            &chosen_queue,
            task_refuse.task_id,
            task_refuse.revision,
            "claim-dec-refuse-1",
        )
        .await;
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_refuse.task_id,
            claimed_refuse.revision,
            "reject-dec-refuse-1",
            DecisionKind::Reject {
                outcome: "refuse".to_owned(),
                reason: Some("Noise limit exceeded for residential zone.".to_owned()),
                public_reason: None,
                result: None,
            },
        )
        .await
        .expect("authorized refusal with reason succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_refuse.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Rejected
    );
    let accepted_refuse = stack
        .casework
        .producer_accepted_for_request(task_refuse.request_id, &task_refuse)
        .await;
    let settled_refuse = match stack.casework.review_result(&accepted_refuse).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available rejected ReviewResult, got {other:?}"),
    };
    assert_eq!(settled_refuse.status, ReviewResultStatus::Rejected);
    assert_eq!(settled_refuse.outcome.as_deref(), Some("refuse"));
    assert_eq!(settled_refuse.result, None);
    assert_eq!(settled_refuse.policy, chosen_policy);

    stack
        .coordinator
        .advance_wait_not_before(run_refuse, &stack.expected.decision_wait_step)
        .await;
    let finished_refuse = stack
        .coordinator
        .wait_for_state(run_refuse, "finished", Duration::from_secs(30))
        .await;
    let inspect_refuse = stack.coordinator.inspect(run_refuse).await;
    assert_expected_duty(
        "decision-rejected",
        &finished_refuse,
        &inspect_refuse,
        &stack.expected.rejected,
    );

    // Visit 4: Corrections requested ("amend" with required reason) -> changes-requested ending, 0 fee calls.
    let run_amend = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-amend-1",
            "app-dec-amend-1",
            1,
            decision_event_data("4", &digest('d'), "craft-fair", "west-quay"),
        )
        .await;
    let task_amend = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-amend-1", Duration::from_secs(20))
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_amend,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_amend = stack
        .casework
        .claim(
            &chosen_queue,
            task_amend.task_id,
            task_amend.revision,
            "claim-dec-amend-1",
        )
        .await;
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_amend.task_id,
            claimed_amend.revision,
            "amend-dec-amend-1",
            DecisionKind::ChangesRequested {
                outcome: "amend".to_owned(),
                reason: Some("Attach a scaled site layout.".to_owned()),
                public_reason: None,
                result: None,
            },
        )
        .await
        .expect("authorized changes-requested decision with reason succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_amend.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::ChangesRequested
    );
    let accepted_amend = stack
        .casework
        .producer_accepted_for_request(task_amend.request_id, &task_amend)
        .await;
    let settled_amend = match stack.casework.review_result(&accepted_amend).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available changes-requested ReviewResult, got {other:?}"),
    };
    assert_eq!(settled_amend.status, ReviewResultStatus::ChangesRequested);
    assert_eq!(settled_amend.outcome.as_deref(), Some("amend"));
    assert_eq!(settled_amend.result, None);
    assert_eq!(settled_amend.policy, chosen_policy);

    stack
        .coordinator
        .advance_wait_not_before(run_amend, &stack.expected.decision_wait_step)
        .await;
    let finished_amend = stack
        .coordinator
        .wait_for_state(run_amend, "finished", Duration::from_secs(30))
        .await;
    let inspect_amend = stack.coordinator.inspect(run_amend).await;
    assert_expected_duty(
        "decision-changes-requested",
        &finished_amend,
        &inspect_amend,
        &stack.expected.changes_requested,
    );

    assert_eq!(
        stack.fee.attempt_count(),
        2,
        "refused and changes-requested branches must make zero additional fee attempts"
    );
    assert_eq!(
        stack.fee.recorded_fee_queries().len(),
        2,
        "refused and changes-requested branches must never invoke Check whether the fee is paid"
    );
    assert!(
        stack
            .casework
            .supervisory_tasks(Some(&unchosen_queue))
            .await
            .is_empty(),
        "unchosen office {unchosen_queue:?} must remain empty across all decision visits"
    );

    println!(
        "DECISION_CORE_PROOF_SUMMARY decidingOffice={} paid={} unpaid={} rejected={} changesRequested={}",
        chosen_queue,
        finished_paid["outcome"],
        finished_unpaid["outcome"],
        finished_refuse["outcome"],
        finished_amend["outcome"],
    );
    stack.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn decision_cancellation_timeout_and_tampered_answer_or_policy_refusals() {
    let mut stack = DecisionStack::start().await;
    let chosen_queue = stack.expected.deciding_office.clone();

    // Visit 1: Producer cancellation in Casework routes to cancelled follow-up
    // with zero downstream fee calls.
    let run_cancel = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-cancel-1",
            "app-dec-cancel-1",
            1,
            decision_event_data("1", &digest('1'), "pop-up-cafe", "east-promenade"),
        )
        .await;
    let task_cancel = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-cancel-1", Duration::from_secs(20))
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_cancel,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let accepted_cancel = stack
        .casework
        .producer_accepted_for_request(task_cancel.request_id, &task_cancel)
        .await;
    stack
        .casework
        .cancel_request(&accepted_cancel, "applicant-withdrew", "cancel-dec-1")
        .await;
    assert_eq!(
        stack
            .casework
            .review_request(task_cancel.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Cancelled
    );
    stack
        .coordinator
        .advance_wait_not_before(run_cancel, &stack.expected.decision_wait_step)
        .await;
    let finished_cancel = stack
        .coordinator
        .wait_for_state(run_cancel, "finished", Duration::from_secs(30))
        .await;
    let inspect_cancel = stack.coordinator.inspect(run_cancel).await;
    assert_expected_duty(
        "decision-cancelled",
        &finished_cancel,
        &inspect_cancel,
        &stack.expected.cancelled,
    );

    // Visit 2: Restart preserves original deadlineAt/timeoutAt; accelerated
    // wait expiry preserves wait budget, leaves named follow-up, makes 0
    // Casework cancel calls, and keeps the Casework task open.
    let run_timeout = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-timeout-1",
            "app-dec-timeout-1",
            1,
            decision_event_data("1", &digest('2'), "lantern-parade", "harbour-walk"),
        )
        .await;
    let task_timeout = stack
        .casework
        .wait_for_open_task_in_queue(&chosen_queue, "app-dec-timeout-1", Duration::from_secs(20))
        .await;
    let (before_restart, before_inspect) = stack
        .coordinator
        .wait_for_active_wait(
            run_timeout,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let original_deadline = before_restart["deadlineAt"]
        .as_str()
        .expect("decision run carries deadlineAt")
        .to_owned();
    let original_wait_timeout = before_inspect["waits"][0]["timeoutAt"]
        .as_str()
        .expect("decision wait carries timeoutAt")
        .to_owned();

    stack.coordinator.stop_process();
    tokio::time::sleep(Duration::from_secs(2)).await;
    stack.coordinator.restart_process().await;

    let after_restart = stack.coordinator.status(run_timeout).await;
    let after_inspect = stack.coordinator.inspect(run_timeout).await;
    assert_eq!(
        after_restart["deadlineAt"].as_str(),
        Some(original_deadline.as_str())
    );
    assert_eq!(
        after_inspect["waits"][0]["timeoutAt"].as_str(),
        Some(original_wait_timeout.as_str())
    );

    stack
        .coordinator
        .expire_wait_timeout_only(run_timeout, &stack.expected.decision_wait_step)
        .await;
    let finished_timeout = stack
        .coordinator
        .wait_for_state(run_timeout, "finished", Duration::from_secs(30))
        .await;
    assert_eq!(
        finished_timeout["deadlineAt"].as_str(),
        Some(original_deadline.as_str())
    );
    let inspect_timeout = stack.coordinator.inspect(run_timeout).await;
    assert_expected_duty(
        "decision-timeout",
        &finished_timeout,
        &inspect_timeout,
        &stack.expected.timeout,
    );
    let timeout_office_runs = stack
        .coordinator
        .list_by_office(&stack.expected.timeout.office)
        .await;
    assert!(timeout_office_runs["runs"]
        .as_array()
        .is_some_and(|runs| runs
            .iter()
            .any(|item| item["runId"] == run_timeout.to_string())));
    assert_eq!(
        stack.proxy.cancel_call_count(),
        0,
        "decision timeout must NEVER call Casework cancel"
    );
    assert_eq!(
        stack
            .casework
            .review_request(task_timeout.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Reviewing
    );
    let open_timeout_task = stack
        .casework
        .supervisory_tasks(Some(&chosen_queue))
        .await
        .into_iter()
        .find(|item| item.request_id == task_timeout.request_id)
        .expect("timed-out decision task must remain visible in Casework");
    assert_eq!(open_timeout_task.state, SupervisoryReviewTaskState::Open);

    // Visit 3: Tampered `status: "answered"` (even with outcome "grant")
    // cannot advance a decision wait and makes zero fee calls.
    let run_tamper_status = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-tamper-status-1",
            "app-dec-tamper-status-1",
            1,
            decision_event_data("1", &digest('3'), "book-market", "civic-plaza"),
        )
        .await;
    let task_tamper_status = stack
        .casework
        .wait_for_open_task_in_queue(
            &chosen_queue,
            "app-dec-tamper-status-1",
            Duration::from_secs(20),
        )
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_tamper_status,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_tamper_status = stack
        .casework
        .claim(
            &chosen_queue,
            task_tamper_status.task_id,
            task_tamper_status.revision,
            "claim-dec-tamper-status-1",
        )
        .await;
    stack
        .proxy
        .set_result_tamper(ResultTamper::WrongDecisionStatusAnswered);
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_tamper_status.task_id,
            claimed_tamper_status.revision,
            "approve-dec-tamper-status-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("real Casework approval succeeds before proxy status tamper");
    stack
        .coordinator
        .advance_wait_not_before(run_tamper_status, &stack.expected.decision_wait_step)
        .await;
    let failed_tamper_status = stack
        .coordinator
        .wait_for_state(run_tamper_status, "failed", Duration::from_secs(30))
        .await;
    assert!(
        failed_tamper_status["failureCode"]
            .as_str()
            .is_some_and(|code| !code.is_empty()),
        "tampered answered status on decision wait must record failureCode, got {failed_tamper_status}"
    );
    assert!(failed_tamper_status["outcome"].is_null());
    stack.proxy.set_result_tamper(ResultTamper::None);

    // Visit 4: Tampered policy digest holds the run in attention with zero fee calls.
    let run_tamper_policy = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-tamper-policy-1",
            "app-dec-tamper-policy-1",
            1,
            decision_event_data("1", &digest('4'), "art-show", "canal-bank"),
        )
        .await;
    let task_tamper_policy = stack
        .casework
        .wait_for_open_task_in_queue(
            &chosen_queue,
            "app-dec-tamper-policy-1",
            Duration::from_secs(20),
        )
        .await;
    stack
        .coordinator
        .wait_for_active_wait(
            run_tamper_policy,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let claimed_tamper_policy = stack
        .casework
        .claim(
            &chosen_queue,
            task_tamper_policy.task_id,
            task_tamper_policy.revision,
            "claim-dec-tamper-policy-1",
        )
        .await;
    stack
        .proxy
        .set_result_tamper(ResultTamper::WrongPolicyDigest);
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_tamper_policy.task_id,
            claimed_tamper_policy.revision,
            "approve-dec-tamper-policy-1",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("real Casework approval succeeds before proxy policy tamper");
    stack
        .coordinator
        .advance_wait_not_before(run_tamper_policy, &stack.expected.decision_wait_step)
        .await;
    let attention_tamper_policy = stack
        .coordinator
        .wait_for_state(run_tamper_policy, "attention", Duration::from_secs(30))
        .await;
    assert!(
        attention_tamper_policy["failureCode"]
            .as_str()
            .is_some_and(|code| !code.is_empty()),
        "tampered policy digest on decision wait must record failureCode, got {attention_tamper_policy}"
    );
    assert!(attention_tamper_policy["outcome"].is_null());
    stack.proxy.set_result_tamper(ResultTamper::None);

    assert_eq!(
        stack.fee.attempt_count(),
        0,
        "cancelled, timed-out, and tampered decision runs must make zero fee attempts"
    );
    assert!(
        stack.fee.recorded_fee_queries().is_empty(),
        "cancelled, timed-out, and tampered decision runs must never invoke Check whether the fee is paid"
    );

    println!(
        "DECISION_BOUNDARY_PROOF_SUMMARY decidingOffice={} cancelled={} timeout={}({}) tamperStatusFailure={} tamperPolicyFailure={}",
        chosen_queue,
        finished_cancel["outcome"],
        finished_timeout["outcome"],
        stack.expected.timeout.office,
        failed_tamper_status["failureCode"],
        attention_tamper_policy["failureCode"],
    );
    stack.stop().await;
}

/// A decision names one exact version and digest of its policy. The digest also
/// covers the producer entry of Coordinator, so a change there is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn a_decision_waits_while_casework_has_another_version_of_its_policy() {
    use office_answer::decision::DECISION_CASEWORK_PROFILE;

    let soon = Duration::from_secs(20);
    let mut stack = DecisionStack::start().await;
    let queue = stack.expected.deciding_office.clone();
    let reviewed = String::from_utf8(DECISION_CASEWORK_PROFILE.casework_yaml.to_vec()).unwrap();
    let changed = reviewed.replacen("receiptRetentionDays: 30", "receiptRetentionDays: 29", 1);
    assert_ne!(changed, reviewed);
    stack.casework.reapply(changed.as_bytes()).await;

    let run = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-policy-1",
            "app-dec-policy-1",
            1,
            decision_event_data("1", &digest('c'), "street-market", "harbour-square"),
        )
        .await;
    let held = stack
        .coordinator
        .wait_for_state(run, "attention", soon)
        .await;
    assert_eq!(held["failureCode"], "review-policy-differs", "{held}");
    assert_eq!(held["uncertain"], false, "{held}");
    assert!(stack.casework.supervisory_tasks(None).await.is_empty());

    // The policy is as the procedure names it again.
    stack.casework.reapply(reviewed.as_bytes()).await;
    stack
        .coordinator
        .retry_same(run, "receiver-recovered", "decision-policy")
        .await;
    stack
        .coordinator
        .wait_for_active_wait(run, &stack.expected.decision_wait_step, soon)
        .await;
    stack
        .casework
        .wait_for_open_task_in_queue(&queue, "app-dec-policy-1", soon)
        .await;
    stack.stop().await;
}

/// Separate public admission of a newer revision for the same application,
/// producer, and policy supersedes the still-open earlier Casework request
/// (`superseded`, zero fee calls) while keeping the new revision an
/// independent run that cannot redirect the earlier case.
///
/// Scope note: this proves Casework request supersession across two separate
/// public event admissions; it is distinct from a future in-run correction
/// loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn decision_new_revision_supersedes_open_request_without_redirecting_earlier_case() {
    use office_answer::decision::PERMITS_SOURCE_NAMESPACE;

    let stack = DecisionStack::start().await;
    let chosen_queue = stack.expected.deciding_office.clone();
    let unchosen_queue = stack.expected.unchosen_office.clone();
    let chosen_policy = stack.casework.policy_for_office(&chosen_queue).clone();
    let application = "app-dec-supersede-1";
    let digest_v1 = digest('5');
    let digest_v2 = digest('6');
    stack.fee.set_fee_state(application, "paid");

    // Admission 1: revision 1 opens a Casework review request and durable wait.
    let run_v1 = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-supersede-v1",
            application,
            1,
            decision_event_data("1", &digest_v1, "street-market", "harbour-square"),
        )
        .await;
    let task_v1 = stack
        .casework
        .wait_for_open_task_for_version(&chosen_queue, application, "1", Duration::from_secs(20))
        .await;
    assert_eq!(task_v1.subject.source, PERMITS_SOURCE_NAMESPACE);
    assert_eq!(task_v1.subject.subject_type, "permit-application");
    assert_eq!(task_v1.subject.id, application);
    assert_eq!(task_v1.subject.version, "1");
    assert_eq!(task_v1.subject.digest.as_str(), digest_v1.as_str());
    stack
        .coordinator
        .wait_for_active_wait(
            run_v1,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;
    let accepted_v1 = stack
        .casework
        .producer_accepted_for_request(task_v1.request_id, &task_v1)
        .await;

    // Admission 2: a separate public event for revision 2 of the same
    // application creates a distinct run and a distinct Casework request,
    // atomically superseding the still-open revision 1 request in Casework.
    let run_v2 = stack
        .coordinator
        .admit_signed_event_with_data(
            "evt-dec-supersede-v2",
            application,
            2,
            decision_event_data("2", &digest_v2, "street-market", "north-pier"),
        )
        .await;
    assert_ne!(
        run_v2, run_v1,
        "new revision admission must start a distinct Coordinator run"
    );
    let task_v2 = stack
        .casework
        .wait_for_open_task_for_version(&chosen_queue, application, "2", Duration::from_secs(20))
        .await;
    assert_ne!(
        task_v2.request_id, task_v1.request_id,
        "new revision must create a distinct Casework request"
    );
    assert_ne!(task_v2.task_id, task_v1.task_id);
    assert_eq!(task_v2.queue, chosen_queue);
    assert_eq!(task_v2.subject.id, application);
    assert_eq!(task_v2.subject.version, "2");
    assert_eq!(task_v2.subject.digest.as_str(), digest_v2.as_str());
    stack
        .coordinator
        .wait_for_active_wait(
            run_v2,
            &stack.expected.decision_wait_step,
            Duration::from_secs(20),
        )
        .await;

    // Real Casework has superseded revision 1 with no approval outcome/result,
    // while revision 2 remains open in the chosen office (0 in unchosen).
    assert_eq!(
        stack
            .casework
            .review_request(task_v1.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Superseded
    );
    let settled_v1 = match stack.casework.review_result(&accepted_v1).await {
        ReviewResultResponse::Available(complete) => complete.value,
        other => panic!("expected available superseded ReviewResult, got {other:?}"),
    };
    assert_eq!(settled_v1.status, ReviewResultStatus::Superseded);
    assert_eq!(settled_v1.outcome, None);
    assert_eq!(settled_v1.result, None);
    assert_eq!(settled_v1.policy, chosen_policy);

    assert_eq!(
        stack
            .casework
            .review_request(task_v2.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Reviewing
    );
    assert!(
        stack
            .casework
            .supervisory_tasks(Some(&unchosen_queue))
            .await
            .is_empty(),
        "unchosen office {unchosen_queue:?} must receive 0 tasks across supersession"
    );
    let context_v2 = stack
        .casework
        .read_context(&chosen_queue, task_v2.task_id)
        .await;
    assert_eq!(context_v2.policy, chosen_policy);
    let snapshot_v2 = match &context_v2.context {
        ReviewTaskContextData::Submitted { snapshot } => snapshot,
        other => panic!("expected submitted context snapshot for revision 2, got {other:?}"),
    };
    assert_no_canary("revision 2 Casework snapshot", snapshot_v2);
    assert_eq!(
        *snapshot_v2,
        json!({ "activity": "street-market", "location": "north-pier" })
    );

    // Approve revision 2 in Casework BEFORE revision 1 polls its wait: proves
    // an approved newer revision for the same application cannot redirect the
    // earlier run away from its superseded result.
    let claimed_v2 = stack
        .casework
        .claim(
            &chosen_queue,
            task_v2.task_id,
            task_v2.revision,
            "claim-dec-supersede-v2",
        )
        .await;
    stack
        .casework
        .decide(
            &chosen_queue,
            claimed_v2.task_id,
            claimed_v2.revision,
            "approve-dec-supersede-v2",
            DecisionKind::Approve {
                outcome: "grant".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("authorized staffed approval of revision 2 succeeds");
    assert_eq!(
        stack
            .casework
            .review_request(task_v2.request_id)
            .await
            .lifecycle,
        ReviewRequestLifecycle::Approved
    );
    assert_eq!(
        stack.fee.attempt_count(),
        0,
        "no fee attempt may occur before revision 2 polls its approval"
    );
    assert!(
        stack.fee.recorded_fee_queries().is_empty(),
        "no fee query may occur before revision 2 polls its approval"
    );

    // Advance revision 1 first: it must settle strictly as superseded with 0
    // fee calls despite revision 2 already being Approved in Casework.
    stack
        .coordinator
        .advance_wait_not_before(run_v1, &stack.expected.decision_wait_step)
        .await;
    let finished_v1 = stack
        .coordinator
        .wait_for_state(run_v1, "finished", Duration::from_secs(30))
        .await;
    assert_no_canary("superseded run status", &finished_v1);
    let inspect_v1 = stack.coordinator.inspect(run_v1).await;
    assert_no_canary("superseded run inspect", &inspect_v1);
    assert_expected_duty(
        "decision-superseded",
        &finished_v1,
        &inspect_v1,
        &stack.expected.superseded,
    );
    assert_eq!(
        stack.fee.attempt_count(),
        0,
        "superseded earlier case must make zero fee attempts"
    );
    assert!(
        stack.fee.recorded_fee_queries().is_empty(),
        "superseded earlier case must trigger zero fee requests"
    );

    // Now advance revision 2: it independently reaches the paid approval duty
    // with one exact fee query, leaving revision 1 immutably superseded.
    stack
        .coordinator
        .advance_wait_not_before(run_v2, &stack.expected.decision_wait_step)
        .await;
    let finished_v2 = stack
        .coordinator
        .wait_for_state(run_v2, "finished", Duration::from_secs(30))
        .await;
    let inspect_v2 = stack.coordinator.inspect(run_v2).await;
    assert_expected_duty(
        "decision-superseding-paid",
        &finished_v2,
        &inspect_v2,
        &stack.expected.paid,
    );
    assert_eq!(
        stack.fee.attempt_count(),
        1,
        "only the independent approved revision 2 may attempt Check whether the fee is paid"
    );
    assert_eq!(
        stack.fee.recorded_fee_queries(),
        vec![query_map(&[("application", application)])],
        "only the independent approved revision 2 may call Check whether the fee is paid"
    );
    assert_eq!(
        stack.coordinator.status(run_v1).await["outcome"],
        finished_v1["outcome"],
        "revision 2 completion must not alter earlier superseded run outcome"
    );

    println!(
        "DECISION_SUPERSEDE_PROOF_SUMMARY decidingOffice={} superseded={}({}) supersedingPaid={}({})",
        chosen_queue,
        finished_v1["outcome"],
        stack.expected.superseded.office,
        finished_v2["outcome"],
        stack.expected.paid.office,
    );
    stack.stop().await;
}
