// SPDX-License-Identifier: Apache-2.0
//! Real Coordinator packages, split roles, replacement and rollback. The
//! receiving products are simulated using the day-ten permit fixture.
use super::*;
use registry_coordinator::{
    definition::CompletionDefinition,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, CompletionObservation, Operation,
        ReadyCall,
    },
    worker::Worker,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

struct Products {
    binding: String,
    runtime: Arc<RuntimeConfig>,
    fixture: Value,
    calls: Mutex<Vec<CallRequest>>,
    applied_writes: Mutex<Vec<CallRequest>>,
    reviews: Mutex<std::collections::BTreeMap<Uuid, Uuid>>,
    revert_on_prepare: Mutex<Option<Uuid>>,
    revert_after_verify: Mutex<Option<Uuid>>,
    reverted_after_verify: Mutex<std::collections::BTreeSet<Uuid>>,
    reviewed_preparations: Mutex<Vec<Uuid>>,
    completed_at: Mutex<Option<chrono::DateTime<Utc>>>,
    reject: AtomicBool,
    wrong_record: AtomicBool,
    changed: AtomicBool,
    bad_receipt: AtomicBool,
    lose_action_reply: AtomicBool,
    lose_assessment: AtomicBool,
}

impl Products {
    async fn publish_decisions(&self, f: &TwoFlowFixture) {
        // The late-decision check rejects a result from the future. Use
        // the Coordinator database clock even when the host clock differs.
        let at = f
            .admin
            .query_one("SELECT clock_timestamp()", &[])
            .await
            .unwrap()
            .get(0);
        *self.completed_at.lock().unwrap() = Some(at);
    }

    fn record_revision(&self, id: Uuid) -> &'static str {
        if self.reverted_after_verify.lock().unwrap().contains(&id)
            || self
                .revert_on_prepare
                .lock()
                .unwrap()
                .is_some_and(|target| {
                    target == id && self.reviewed_preparations.lock().unwrap().contains(&id)
                })
        {
            "3"
        } else if self.changed.load(Ordering::SeqCst) {
            "2"
        } else {
            "1"
        }
    }
}

#[async_trait::async_trait]
impl AdapterSet for Products {
    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        let call = self.call_attempt_as(request, prepared, final_attempt, caller);
        Ok(
            ReadyCall::new(request.operation, std::time::Duration::ZERO, call)
                .signed_in_as(Some([1; 32])),
        )
    }

    fn late_decision_grant(
        &self,
        workflow: &str,
        policy: &str,
        profile: &str,
        revision: &str,
    ) -> Option<String> {
        self.runtime
            .late_decision_grant(workflow, policy, profile, revision)
    }
    async fn prepare_reviewed_action(
        &self,
        request: &CallRequest,
        target: &str,
        record_type: &str,
    ) -> Result<Option<Vec<u8>>, CallOutcome> {
        assert_eq!(target, "applicationId");
        assert_eq!(record_type, "permit-application");
        let id = Uuid::parse_str(request.input["input"][target].as_str().unwrap()).unwrap();
        let prepared = self.prepare(request).await?;
        self.reviewed_preparations.lock().unwrap().push(id);
        Ok(prepared)
    }
    async fn reviewed_action_receipt(
        &self,
        request: &CallRequest,
        prepared: &[u8],
    ) -> registry_coordinator::protocol::ReconciliationOutcome {
        let saved: Value = serde_json::from_slice(prepared).unwrap();
        assert_eq!(saved["input"], request.input);
        assert!(self
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.idempotency_key == request.idempotency_key && c.input == request.input));
        let expected = if self.reject.load(Ordering::SeqCst) {
            "refuse-application"
        } else {
            "approve-application"
        };
        let action = &request.operation_contract.as_ref().unwrap().action_id;
        assert_eq!(action, expected);
        let mut value = self.fixture["replies"]["approve"][0]["value"].clone();
        value["action"] = json!(action);
        if !self.bad_receipt.load(Ordering::SeqCst) {
            value["results"]["decided-application"]["recordId"] =
                request.input["input"]["applicationId"].clone();
        }
        registry_coordinator::protocol::ReconciliationOutcome::Confirmed(value)
    }
    fn binding_digest(&self) -> &str {
        &self.binding
    }
    fn binding_digest_for(&self, workflow: &registry_coordinator::definition::Workflow) -> String {
        self.runtime.binding_digest_for(workflow).unwrap()
    }

    async fn prepare(&self, request: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        assert_eq!(request.operation, Operation::InvokeBregAction);
        let id =
            Uuid::parse_str(request.input["input"]["applicationId"].as_str().unwrap()).unwrap();
        let prepared = json!({
            "input": request.input,
            "revision": self.record_revision(id),
        });
        Ok(Some(serde_json::to_vec(&prepared).unwrap()))
    }

    async fn call_prepared(&self, request: &CallRequest, prepared: Option<&[u8]>) -> CallOutcome {
        if request.operation == Operation::InvokeBregAction {
            let saved: Value =
                serde_json::from_slice(prepared.expect("reviewed action prepared")).unwrap();
            assert_eq!(saved["input"], request.input);
            let id =
                Uuid::parse_str(request.input["input"]["applicationId"].as_str().unwrap()).unwrap();
            if saved["revision"].as_str() != Some(self.record_revision(id)) {
                self.calls.lock().unwrap().push(request.clone());
                return CallOutcome::Refused {
                    code: "product-refused".into(),
                };
            }
        }
        let outcome = self.call(request).await;
        if request.operation == Operation::InvokeBregAction
            && matches!(outcome, CallOutcome::Success(_))
        {
            self.applied_writes.lock().unwrap().push(request.clone());
            if self.lose_action_reply.swap(false, Ordering::SeqCst) {
                return CallOutcome::Uncertain {
                    code: "transport-uncertain".into(),
                };
            }
        }
        outcome
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.calls.lock().unwrap().push(request.clone());
        let step = match request.connection.as_str() {
            "permits" if request.operation == Operation::InvokeBregAction => "approve",
            "permits" => "read-application",
            "digester" => "digest",
            "review" => "request-review",
            "assessor" => "assess",
            "notices" => "await-review",
            _ => panic!("unexpected permit operation"),
        };
        if step == "assess" && self.lose_assessment.load(Ordering::SeqCst) {
            return CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            };
        }
        let mut value = self.fixture["replies"][step][0]["value"].clone();
        match step {
            "read-application" => {
                if !self.wrong_record.load(Ordering::SeqCst) {
                    value["data"]["recordId"] = request.input["recordId"].clone();
                }
                if let Some(id) = value["data"]["recordId"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                {
                    let revision = self.record_revision(id);
                    if revision != "1" {
                        value["data"]["revisionId"] = json!(revision);
                    }
                    // After the verification read succeeds, simulate a change and
                    // revert before the register commits the frozen action.
                    if self
                        .revert_after_verify
                        .lock()
                        .unwrap()
                        .is_some_and(|target| {
                            target == id && self.reviewed_preparations.lock().unwrap().contains(&id)
                        })
                    {
                        self.reverted_after_verify.lock().unwrap().insert(id);
                    }
                } else if self.changed.load(Ordering::SeqCst) {
                    value["data"]["revisionId"] = json!("2");
                }
            }
            "request-review" => {
                let application =
                    Uuid::parse_str(request.input["subject"]["id"].as_str().unwrap()).unwrap();
                let id = Uuid::new_v4();
                assert!(self
                    .reviews
                    .lock()
                    .unwrap()
                    .insert(application, id)
                    .is_none());
                value["subject"] = request.input["subject"].clone();
                value["requestId"] = json!(id);
            }
            "approve" => {
                let expected = if self.reject.load(Ordering::SeqCst) {
                    "refuse-application"
                } else {
                    "approve-application"
                };
                assert_eq!(
                    request.operation_contract.as_ref().unwrap().action_id,
                    expected
                );
                value["action"] = json!(expected);
                value["results"]["decided-application"]["recordId"] =
                    if self.bad_receipt.load(Ordering::SeqCst) {
                        json!(Uuid::new_v4())
                    } else {
                        request.input["input"]["applicationId"].clone()
                    }
            }
            _ => {}
        }
        CallOutcome::Success(value)
    }

    async fn observe_completion(
        &self,
        _: &CallRequest,
        accepted: &Value,
        _: &CompletionDefinition,
    ) -> CompletionObservation {
        let Some(completed) = *self.completed_at.lock().unwrap() else {
            return CompletionObservation::Pending { retry_after: None };
        };
        let mut reply = self.fixture["waits"]["await-review"]["value"].clone();
        reply["subject"] = accepted["subject"].clone();
        reply["requestId"] = accepted["requestId"].clone();
        reply["resultId"] = json!(Uuid::new_v4());
        if self.reject.load(Ordering::SeqCst) {
            reply["status"] = json!("rejected");
            reply["outcome"] = json!("rejected");
        }
        reply["completedAt"] = json!(completed);
        reply["availableUntil"] = json!(completed + chrono::Duration::days(10));
        CompletionObservation::Settled(reply)
    }
}

async fn drain(worker: &Worker) {
    for _ in 0..32 {
        if !worker.tick().await.unwrap() {
            return;
        }
    }
    panic!("permit worker did not idle");
}

#[tokio::test]
async fn permit_replacement_and_rollback_preserve_each_wait_and_office() {
    rehearse(8, "expedited", None).await
}

#[tokio::test]
async fn permit_replacement_stops_on_day_seven_without_a_reminder_or_late_write() {
    rehearse(7, "permits", None).await
}

#[tokio::test]
async fn only_the_designated_officer_can_use_the_original_decision_once_after_rollback() {
    rehearse(7, "permits", Some("approved")).await;
    rehearse(8, "expedited", Some("rejected")).await;
}

#[tokio::test]
async fn a_late_decision_reads_the_submitted_state_in_the_codes_of_its_register() {
    rehearse(7, "permits", Some("own-codes")).await;
}

#[tokio::test]
async fn a_late_decision_stays_closed_while_the_submitted_state_is_unknown_or_withheld() {
    rehearse(7, "permits", Some("unknown-state")).await;
    rehearse(7, "permits", Some("withheld-state")).await;
}

#[tokio::test]
async fn an_application_changed_before_dispatch_allows_resolution_after_cancellation() {
    rehearse(7, "permits", Some("changed")).await;
    rehearse(8, "expedited", Some("reverted")).await;
}

#[tokio::test]
async fn a_lost_reply_stays_uncertain_when_the_application_changes_before_the_retry() {
    rehearse(7, "permits", Some("lost-assessment")).await;
}

#[tokio::test]
async fn a_persistently_wrong_application_never_reaches_review_even_after_restart() {
    rehearse(7, "permits", Some("wrong-record")).await;
}

#[tokio::test]
async fn a_receipt_for_another_application_cannot_close_the_original_handover() {
    rehearse(7, "permits", Some("mismatch")).await;
    rehearse(8, "expedited", Some("inadmissible")).await;
}

#[tokio::test]
async fn a_lost_late_action_requires_a_receipt_even_with_a_known_caller() {
    rehearse(7, "permits", Some("lost-action")).await;
}

#[tokio::test]
async fn a_late_refusal_receipt_recovers_using_the_requested_action() {
    rehearse(8, "expedited", Some("rejected-mismatch")).await;
}

#[tokio::test]
async fn an_application_changed_and_reverted_never_dispatches_a_timely_decision() {
    rehearse_timely_reversal(false, false).await;
    rehearse_timely_reversal(true, false).await;
}

#[tokio::test]
async fn a_post_preparation_reversal_refuses_dispatch_without_refreshing_conditions() {
    rehearse_timely_reversal(false, true).await;
    rehearse_timely_reversal(true, true).await;
}

fn permit_source() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision")
}

fn configure_permit_fixture(f: &mut TwoFlowFixture) {
    let example = yaml_value(
        include_str!("../../../../products/coordinator/examples/permit-decision/runtime.yaml"),
        registry_coordinator::runtime::API_VERSION,
        registry_coordinator::runtime::KIND,
    )
    .unwrap();
    f.doc["connections"] = example["connections"].clone();
    f.doc["connections"]["review"]["requestLink"] =
        json!("https://staff.example.test/casework/tasks#requestId={requestId}");
    f.workflow_profiles.insert(
        "permit-flow".into(),
        (
            vec!["producer-wide".into()],
            vec!["operator".into(), "operator-a".into()],
            vec!["operator".into()],
        ),
    );
}

fn permit_products(
    runtime: &Arc<RuntimeConfig>,
    definition: &registry_coordinator::definition::Definition,
    source: &std::path::Path,
) -> Arc<Products> {
    let fixture = registry_platform_yaml::Reader::new("reply-on-day-ten.yaml")
        .scan(&fs::read(source.join("fixtures/reply-on-day-ten.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    Arc::new(Products {
        binding: runtime.binding_digest_for(&definition.workflow).unwrap(),
        runtime: runtime.clone(),
        fixture,
        calls: Default::default(),
        applied_writes: Default::default(),
        reviews: Default::default(),
        revert_on_prepare: Default::default(),
        revert_after_verify: Default::default(),
        reverted_after_verify: Default::default(),
        reviewed_preparations: Default::default(),
        completed_at: Default::default(),
        reject: AtomicBool::new(false),
        wrong_record: AtomicBool::new(false),
        changed: AtomicBool::new(false),
        bad_receipt: AtomicBool::new(false),
        lose_action_reply: AtomicBool::new(false),
        lose_assessment: AtomicBool::new(false),
    })
}

async fn rehearse_timely_reversal(reject: bool, after_verify: bool) {
    let mut f = TwoFlowFixture::start().await;
    let source = permit_source();
    let original = f.pin(&source, "permit-original");
    configure_permit_fixture(&mut f);
    let (_, runtime, flows) = f.runtime("normal.yaml", json!([original]));
    let definition = &flows.get("permit-flow").unwrap().definition;
    let products = permit_products(&runtime, definition, &source);
    products.reject.store(reject, Ordering::SeqCst);
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &flows, &[], None)
        .await
        .unwrap();
    let store = deployment::open(&runtime, false).await.unwrap();
    let binding = products.binding_digest_for(&definition.workflow);
    let reverted = Uuid::new_v4();
    let current = Uuid::new_v4();
    if after_verify {
        *products.revert_after_verify.lock().unwrap() = Some(reverted);
    } else {
        *products.revert_on_prepare.lock().unwrap() = Some(reverted);
    }
    let reverted_run = store
        .admit(
            definition,
            json!({"applicationId": reverted}),
            "producer",
            "reverted",
            &binding,
        )
        .await
        .unwrap();
    let current_run = store
        .admit(
            definition,
            json!({"applicationId": current}),
            "producer",
            "current",
            &binding,
        )
        .await
        .unwrap();
    drain(&Worker::new(store.clone(), products.clone())).await;
    for run in [reverted_run, current_run] {
        assert_eq!(store.status(run).await.unwrap().step, "await-review");
    }
    advance_days(&f, 1).await;
    products.publish_decisions(&f).await;
    drain(&Worker::new(store.clone(), products.clone())).await;

    let expected_step = if reject { "refuse" } else { "approve" };
    let expected_outcome = if reject { "refused" } else { "approved" };
    let expected_action = if reject {
        "refuse-application"
    } else {
        "approve-application"
    };
    let expected_failure = if after_verify {
        "product-refused"
    } else {
        "target-conditions-mismatch"
    };

    let reverted_held = store.inspect(reverted_run, &binding).await.unwrap();
    assert_eq!(reverted_held.run.step, expected_step);
    assert!(reverted_held.run.outcome.is_none(), "{reverted_held:?}");
    assert_eq!(
        reverted_held.run.failure_code.as_deref(),
        Some(expected_failure),
        "{reverted_held:?}"
    );
    let current_status = store.status(current_run).await.unwrap();
    assert_eq!(
        current_status.outcome.as_deref(),
        Some(expected_outcome),
        "{current_status:?}"
    );

    if after_verify {
        assert_eq!(reverted_held.run.state, "failed");
        assert!(reverted_held.recovery.retry_allowed);
        // Replaying the failed command must reuse the original frozen condition
        // without calling prepare_reviewed_action again.
        store.retry_same(reverted_run, &binding).await.unwrap();
    }

    // Replaying admission or draining again must not trigger a second mutation.
    let replay = store
        .admit(
            definition,
            json!({"applicationId": current}),
            "producer",
            "current",
            &binding,
        )
        .await
        .unwrap();
    assert_eq!(replay, current_run);
    drain(&Worker::new(store.clone(), products.clone())).await;

    if after_verify {
        let after_retry = store.inspect(reverted_run, &binding).await.unwrap();
        assert_eq!(after_retry.run.step, expected_step);
        assert_eq!(after_retry.run.state, "failed");
        assert!(after_retry.run.outcome.is_none(), "{after_retry:?}");
        assert_eq!(
            after_retry.run.failure_code.as_deref(),
            Some("product-refused"),
            "{after_retry:?}"
        );
    }

    {
        let prepared = products.reviewed_preparations.lock().unwrap();
        assert_eq!(prepared.len(), 2);
        let calls = products.calls.lock().unwrap();
        for id in [current, reverted] {
            assert_eq!(prepared.iter().filter(|&&seen| seen == id).count(), 1);
            assert_eq!(
                calls
                    .iter()
                    .filter(|c| c.operation == Operation::ReadRecord
                        && c.input["recordId"] == json!(id))
                    .count(),
                2
            );
        }
        let dispatches = |id: Uuid| {
            calls
                .iter()
                .filter(|c| {
                    c.operation == Operation::InvokeBregAction
                        && c.input["input"]["applicationId"] == json!(id)
                })
                .count()
        };
        assert_eq!(dispatches(current), 1);
        assert_eq!(dispatches(reverted), if after_verify { 2 } else { 0 });
        let applied = products.applied_writes.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].input["input"]["applicationId"], json!(current));
        assert_eq!(
            applied[0].operation_contract.as_ref().unwrap().action_id,
            expected_action
        );
    }
    drop((migration, store));
    f.stop().await;
}

fn remove_reminder(xml: &mut String, workflow: &mut String) {
    let ids = [
        "Reminder",
        "review-pending",
        "remind-office",
        "Reminder_end",
        "Check",
        "Pending",
        "Settled",
        "After_notice",
    ];
    let nodes = roxmltree::Document::parse(xml)
        .unwrap()
        .descendants()
        .filter(|n| {
            ["id", "bpmnElement"]
                .iter()
                .any(|key| n.attribute(*key).is_some_and(|id| ids.contains(&id)))
        })
        .map(|node| node.range())
        .collect::<Vec<_>>();
    for range in nodes.into_iter().rev() {
        xml.replace_range(range, "");
    }
    for (start, end) in [
        ("\n  remind-office:", "\n  assess-permit:"),
        ("\n    remind-office:", "\n    decide:"),
    ] {
        workflow.replace_range(
            workflow.find(start).unwrap()..workflow.find(end).unwrap(),
            "",
        );
    }
}

async fn advance_days(f: &TwoFlowFixture, days: i64) {
    f.admin.batch_execute(&format!(
        "UPDATE {0}.completion_waits SET started_at=started_at-interval '{days} days', timeout_at=timeout_at-interval '{days} days', not_before=clock_timestamp()-interval '1 second';
         UPDATE {0}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'",f.namespace)).await.unwrap();
}

async fn rehearse(stop_days: i64, office: &str, late: Option<&str>) {
    let mut f = TwoFlowFixture::start().await;
    let source = permit_source();
    let project = f.root_path.join("permit-project");
    fs::create_dir_all(project.join("generated")).unwrap();
    for file in [
        "workflow.yaml",
        "procedure.bpmn",
        "functions.rhai",
        "generated/permits.contract.json",
    ] {
        fs::copy(source.join(file), project.join(file)).unwrap();
    }
    // This register calls the state `lifecycle`, records a submission as
    // LODGED and uses `status` for something else.
    let state = match late {
        Some("own-codes") => Some(("lifecycle", "LODGED")),
        Some("unknown-state") => Some(("lifecycle", "ACCEPTED")),
        Some("withheld-state") => Some(("intakeState", "LODGED")),
        _ => None,
    };
    if state.is_some() {
        let functions = project.join("functions.rhai");
        let text = fs::read_to_string(&functions).unwrap();
        let conventional = "domainData.status == \"submitted\"";
        assert_eq!(text.matches(conventional).count(), 1);
        fs::write(
            &functions,
            text.replace(conventional, "domainData.lifecycle == \"LODGED\""),
        )
        .unwrap();
    }
    let original = f.pin(&project, "permit-original");
    let timer = project.join("procedure.bpmn");
    let mut xml = fs::read_to_string(&timer)
        .unwrap()
        .replace(">P14D<", &format!(">P{stop_days}D<"));
    let workflow = project.join("workflow.yaml");
    let mut changed = fs::read_to_string(&workflow)
        .unwrap()
        .replace(
            "    permits:\n      label:",
            &format!("    {office}:\n      label:"),
        )
        .replace("office: permits", &format!("office: {office}"));
    if stop_days == 7 {
        remove_reminder(&mut xml, &mut changed);
    }
    if late.is_some() {
        // The run limit belongs to another office than the review.
        changed = changed
            .replace(
                &format!("    {office}:\n      label:"),
                &format!("    limits:\n      label: Run limits\n    {office}:\n      label:"),
            )
            .replace(
                &format!("  deadlineFollowUp:\n    office: {office}"),
                "  deadlineFollowUp:\n    office: limits",
            );
        assert!(changed.contains("office: limits"));
        let codes = state.map_or_else(String::new, |(field, code)| {
            format!(", statusField: {field}, submittedStatus: {code}")
        });
        // The operators know this case by its application, before the late
        // decision and in the case that continues it.
        let field = "      applicationId:\n        type: string\n        format: uuid\n";
        assert_eq!(changed.matches(field).count(), 1);
        changed = changed
            .replace(
                field,
                &format!("{field}        pattern: '^[0-9a-f-]{{36}}$'\n        maxLength: 36\n"),
            )
            .replace(
                "workflow:\n",
                "workflow:\n  caseReference: {path: /applicationId, label: Application}\n",
            );
        changed = changed.replace("work: Check whether the officer task is still open.", &format!("work: Check whether the officer task is still open.\n        lateDecision: {{from: await-review, policy: accept-late, limit: P2D{codes}}}"));
    }
    fs::write(&timer, xml).unwrap();
    fs::write(&workflow, changed).unwrap();
    let replacement = f.pin(&project, "permit-replacement");
    configure_permit_fixture(&mut f);
    if late.is_some() {
        f.doc["deployment"]["workflows"]["permit-flow"]["lateDecisionPolicies"] = json!({"accept-late":{"profile":"operator-a","notice":"office-receipt","workflowRevision":registry_coordinator::definition::Definition::load(&project).unwrap().digest}});
    }
    let (_, runtime, flows) = f.runtime("normal.yaml", json!([original]));
    if late.is_some() {
        let current_issuers = f.doc["deployment"]["authentication"]["issuers"].clone();
        let provider = f.doc["deployment"]["authentication"]["issuers"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap();
        provider["issuer"] = json!("https://other.example.org");
        let path = f.write_runtime_file("another-issuer.yaml", &[("permit-flow", &replacement)]);
        let repointed = RuntimeConfig::load(&path).unwrap();
        f.doc["deployment"]["authentication"]["issuers"] = current_issuers;
        let revision = registry_coordinator::definition::Definition::load(&project)
            .unwrap()
            .digest;
        let grant = |cfg: &RuntimeConfig| {
            cfg.late_decision_grant("permit-flow", "accept-late", "operator-a", &revision)
                .unwrap()
        };
        assert_ne!(grant(&runtime), grant(&repointed));
        let wrong = format!("sha256:{}", "0".repeat(64));
        assert!(runtime
            .late_decision_grant("permit-flow", "accept-late", "operator-a", &wrong)
            .is_none());
    }
    let (_, short_runtime, short_flows) = f.runtime("short.yaml", json!([replacement]));
    if late.is_some() {
        let mut changed = deployment::config(&short_runtime).unwrap().clone();
        changed
            .workflows
            .values_mut()
            .next()
            .unwrap()
            .late_decision_policies
            .values_mut()
            .next()
            .unwrap()
            .workflow_revision =
            registry_platform_yaml::Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        assert!(deployment::load_workflows(&changed).is_err());
    }
    f.doc["connections"]["review"]["baseUrl"] = json!("https://another-casework.example.org");
    let (_, redirected, redirected_flows) = f.runtime("redirected.yaml", json!([replacement]));
    let mut missing = deployment::config(&runtime).unwrap().clone();
    missing
        .workflows
        .values_mut()
        .next()
        .unwrap()
        .recovery_profiles
        .clear();
    assert!(
        matches!(deployment::load_workflows(&missing),Err(error) if error.code=="coordinator.deployment.configuration")
    );
    let flow = "permit-flow";
    let definition = &flows.get(flow).unwrap().definition;
    let short = &short_flows.get(flow).unwrap().definition;
    assert_ne!(definition.digest, short.digest);
    assert_eq!(short.workflow.reminders.is_empty(), stop_days == 7);
    let mut products = permit_products(&runtime, definition, &source);
    if state.is_some() {
        let fixture = &mut Arc::get_mut(&mut products).unwrap().fixture;
        let fields = &mut fixture["replies"]["read-application"][0]["value"]["data"]["domainData"];
        fields["lifecycle"] = json!("LODGED");
        fields["status"] = json!("archived");
    }
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    let mut runs = vec![];
    let mut applications = vec![];
    for (key, config, selection) in [
        ("a", &runtime, &flows),
        ("b", &short_runtime, &short_flows),
        ("c", &runtime, &flows),
    ] {
        deployment::apply(&migration, config, selection, &[], None)
            .await
            .unwrap();
        let store = deployment::open(config, false).await.unwrap();
        let admitted = &selection.get(flow).unwrap().definition;
        let application = Uuid::new_v4();
        applications.push(application);
        let run = store
            .admit(
                admitted,
                json!({"applicationId":application}),
                "producer",
                key,
                &products.binding_digest_for(&admitted.workflow),
            )
            .await
            .unwrap();
        if key == "b" && late == Some("wrong-record") {
            products.wrong_record.store(true, Ordering::SeqCst);
            let before = products.calls.lock().unwrap().len();
            let binding = products.binding_digest_for(&admitted.workflow);
            drain(&Worker::new(store.clone(), products.clone())).await;
            let held = store.inspect(run, &binding).await.unwrap();
            assert_eq!(held.run.step, "read-application");
            assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
            assert!(held.effects.is_empty());
            drop(store);

            let reopened = deployment::open(config, false).await.unwrap();
            reopened.retry_same(run, &binding).await.unwrap();
            drain(&Worker::new(reopened.clone(), products.clone())).await;
            let held = reopened.inspect(run, &binding).await.unwrap();
            assert_eq!(held.run.step, "read-application");
            assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
            assert!(held.effects.is_empty());
            {
                let calls = products.calls.lock().unwrap();
                let attempts = &calls[before..];
                assert_eq!(attempts.len(), 2);
                assert!(attempts.iter().all(|request| {
                    request.operation == Operation::ReadRecord
                        && request.input["recordId"] == json!(application)
                }));
            }
            drop((migration, reopened));
            f.stop().await;
            return;
        }
        drain(&Worker::new(store.clone(), products.clone())).await;
        let status = store.status(run).await.unwrap();
        assert_eq!(status.step, "await-review", "{status:?}");
        let days:i64=f.admin.query_one(&format!("SELECT extract(day FROM timeout_at-started_at)::bigint FROM {}.completion_waits WHERE run_id=$1",f.namespace),&[&run]).await.unwrap().get(0);
        assert_eq!(days, if key == "b" { stop_days } else { 14 });
        runs.push(run);
        if key == "b" {
            let replay = store
                .admit(
                    definition,
                    json!({"applicationId":applications[0]}),
                    "producer",
                    "a",
                    &products.binding,
                )
                .await
                .unwrap();
            assert_eq!(replay, runs[0]);
            let redirected_result =
                deployment::apply(&migration, &redirected, &redirected_flows, &[], None).await;
            assert!(matches!(redirected_result,Err(error) if error.code=="live-binding-conflict"));
        }
    }
    let store = deployment::open(&runtime, false).await.unwrap();
    let mut counts: Vec<_> = store
        .doctor()
        .await
        .unwrap()
        .revisions
        .into_iter()
        .map(|r| r.waiting)
        .collect();
    counts.sort();
    assert_eq!(counts, [1, 2]);
    let b = runs[1];
    let original_request = products.reviews.lock().unwrap()[&applications[1]];
    // With a day-seven stop, B is already closed when the late event comes.
    // The other variant misses its reminder date during an outage, and
    // resumes with a fresh read on day ten.
    let closed = if stop_days == 7 {
        advance_days(&f, 7).await;
        drain(&Worker::new(store.clone(), products.clone())).await;
        for &run in &[runs[0], runs[2]] {
            let waiting = store.inspect(run, &products.binding).await.unwrap();
            assert_eq!(waiting.run.step, "await-review");
            assert_eq!(waiting.reminders.len(), 1);
            assert_eq!(waiting.reminders[0].state, "accepted");
        }
        let closed = store
            .inspect(b, &products.binding_digest_for(&short.workflow))
            .await
            .unwrap();
        assert_eq!(closed.run.outcome.as_deref(), Some("review-timed-out"));
        assert!(closed.reminders.is_empty());
        assert_eq!(closed.follow_up.as_ref().unwrap().office, office);
        advance_days(&f, 3).await;
        Some(serde_json::to_value(closed).unwrap())
    } else {
        advance_days(&f, 10).await;
        None
    };
    products.publish_decisions(&f).await;
    if closed.is_some() {
        store.wake("review", original_request).await.unwrap();
    }
    drain(&Worker::new(store.clone(), products.clone())).await;
    for &run in &[runs[0], runs[2]] {
        let status = store.status(run).await.unwrap();
        assert_eq!(status.workflow_revision, definition.digest);
        assert_eq!(status.outcome.as_deref(), Some("approved"), "{status:?}");
    }
    if let Some(before) = closed {
        let after = store
            .inspect(b, &products.binding_digest_for(&short.workflow))
            .await
            .unwrap();
        assert_eq!(serde_json::to_value(after).unwrap(), before);
    }
    let status = store.status(b).await.unwrap();
    assert_eq!(status.workflow_revision, short.digest);
    assert_eq!(status.outcome.as_deref(), Some("review-timed-out"));
    let revisions = store.doctor().await.unwrap().revisions;
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].outstanding, 1);
    assert_eq!(revisions[0].workflow_revision, short.digest);
    {
        let calls = products.calls.lock().unwrap();
        let count = |op| calls.iter().filter(|c| c.operation == op).count();
        assert_eq!(count(Operation::SubmitReviewRequest), 3);
        assert_eq!(
            count(Operation::SubmitMessage),
            if stop_days == 7 { 2 } else { 0 }
        );
        assert_eq!(count(Operation::InvokeBregAction), 2);
        for (index, application) in applications.iter().enumerate() {
            assert_eq!(
                calls
                    .iter()
                    .any(|c| c.operation == Operation::InvokeBregAction
                        && c.input["input"]["applicationId"] == json!(application)),
                index != 1
            );
        }
        assert_eq!(
            calls.iter().filter(|c| c.connection == "assessor").count(),
            2
        );
    }
    let authenticator = Arc::new(
        deployment::config(&runtime)
            .unwrap()
            .authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap(),
    );
    let (origin, server) = serve_fixture(HttpState {
        recovery_only: false,
        store: store.clone(),
        runtime: runtime.clone(),
        workflows: flows.clone(),
        authenticator,
        adapters: products.clone(),
    })
    .await;
    let http = registry_platform_httputil::reqwest_client();
    let operator = f.token("operator", "operator", "coordinator:operate");
    let listed: Value = http
        .get(format!("{origin}/v1/runs?office={office}"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["runs"][0]["runId"], json!(b), "{listed}");
    assert!(!listed.to_string().contains("requestLink"));
    let inspection: Value = http
        .get(format!("{origin}/v1/runs/{b}/inspect"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        inspection["followUp"]["resolution"],
        "source-confirmation-required"
    );
    assert_eq!(inspection["followUp"]["office"], office);
    assert_eq!(
        inspection["followUp"]["requestLink"],
        format!("https://staff.example.test/casework/tasks#requestId={original_request}")
    );
    let producer = f.token("producer-wide", "owner-wide", "coordinator:start");
    let readonly = f.token("operator-a", "operator-a", "coordinator:operate");
    let outside = f.token(
        "deployment-operator",
        "deployment-operator",
        "coordinator:operate",
    );
    for (credential, expected) in [
        (&producer, 403),
        (&readonly, 403),
        (&outside, 404),
        (&operator, 409),
    ] {
        let response = http
            .post(format!("{origin}/v1/runs/{b}/resolve-follow-up"))
            .bearer_auth(credential)
            .json(&json!({"reasonCode":"settled-out-of-band","operatorReference":"receipt-1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == 409 {
            let refusal = response.json::<Value>().await.unwrap();
            assert_eq!(refusal["code"], "reconcile.refused");
            assert!(refusal["detail"].as_str().unwrap().contains("handover"));
        }
    }
    assert_eq!(store.doctor().await.unwrap().revisions[0].outstanding, 1);
    if let Some(kind) = late {
        let authorize = |token: &str| {
            http.post(format!("{origin}/v1/runs/{b}/accept-late-decision"))
                .bearer_auth(token)
                .json(&json!({"reasonCode":"other","operatorReference":"office-disposition-1"}))
                .send()
        };
        for (token, status) in [(&operator, 403), (&producer, 403), (&outside, 404)] {
            assert_eq!(authorize(token).await.unwrap().status(), status);
        }
        let resolve = |credential: &str, notice: &str| {
            http.post(format!("{origin}/v1/runs/{b}/resolve-late-decision"))
                .bearer_auth(credential)
                .json(&json!({"outcomeReference":"remedy-7","noticeReference":notice}))
                .send()
        };
        if matches!(kind, "unknown-state" | "withheld-state") {
            // Everything else about the retained decision is in order.
            for _ in 0..2 {
                assert_eq!(authorize(&readonly).await.unwrap().status(), 409);
            }
            drain(&Worker::new(store.clone(), products.clone())).await;
            let open = store
                .inspect(b, &products.binding_digest_for(&short.workflow))
                .await
                .unwrap();
            assert!(open.follow_up.unwrap().resolved_at.is_none());
            assert_eq!(store.doctor().await.unwrap().revisions[0].outstanding, 1);
            assert_eq!(
                products
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|c| c.operation == Operation::InvokeBregAction)
                    .count(),
                2
            );
            server.stop().await;
            drop((migration, store));
            f.stop().await;
            return;
        }
        products.changed.store(true, Ordering::SeqCst);
        assert_eq!(authorize(&readonly).await.unwrap().status(), 409);
        if kind == "inadmissible" {
            assert_eq!(
                resolve(&operator, "receipt-42").await.unwrap().status(),
                403
            );
            assert_eq!(resolve(&readonly, "remedy-7").await.unwrap().status(), 400);
            let resolved = resolve(&readonly, "receipt-42").await.unwrap();
            assert_eq!(resolved.status(), 200);
            let resolved: Value = resolved.json().await.unwrap();
            // This office may close the case but not retry its calls.
            assert_eq!(resolved["recovery"]["retryAuthorized"], false, "{resolved}");
            products.changed.store(false, Ordering::SeqCst);
            assert_eq!(authorize(&readonly).await.unwrap().status(), 409);
            assert!(store.doctor().await.unwrap().revisions.is_empty());
            assert_eq!(
                products
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|c| c.operation == Operation::InvokeBregAction)
                    .count(),
                2
            );
            server.stop().await;
            drop((migration, store));
            f.stop().await;
            return;
        }
        let is_rejected = matches!(kind, "rejected" | "rejected-mismatch");
        let needs_receipt = matches!(kind, "mismatch" | "rejected-mismatch" | "lost-action");
        let is_changed = matches!(kind, "changed" | "reverted");
        products.changed.store(false, Ordering::SeqCst);
        if kind == "lost-assessment" {
            products.lose_assessment.store(true, Ordering::SeqCst);
            let linked: Value = authorize(&readonly).await.unwrap().json().await.unwrap();
            let child = Uuid::parse_str(linked["runId"].as_str().unwrap()).unwrap();
            let worker = Worker::new(store.clone(), products.clone());
            drain(&worker).await;
            let lost = store.status(child).await.unwrap();
            assert!(lost.uncertain);
            assert_eq!(lost.failure_code.as_deref(), Some("transport-uncertain"));

            // The retry stops at the changed application, before it calls again.
            products.changed.store(true, Ordering::SeqCst);
            store
                .retry_same(child, &products.binding_digest_for(&short.workflow))
                .await
                .unwrap();
            drain(&worker).await;
            let held = store.status(child).await.unwrap();
            assert_eq!(held.state, "attention");
            assert_eq!(
                held.failure_code.as_deref(),
                Some("target-conditions-mismatch")
            );
            assert!(held.uncertain, "the first call may have taken effect");
            assert_eq!(
                products
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|c| c.connection == "assessor")
                    .count(),
                3
            );

            // A cancellation does not settle that call, so the office cannot
            // close the case yet.
            let cancel = http
                .post(format!("{origin}/v1/runs/{child}/cancel"))
                .bearer_auth(&operator)
                .json(&json!({"reasonCode":"request-withdrawn","operatorReference":"changed-7"}))
                .send()
                .await
                .unwrap();
            assert_eq!(cancel.status(), 200);
            assert_eq!(
                resolve(&readonly, "receipt-42").await.unwrap().status(),
                409
            );
            server.stop().await;
            drop((worker, migration, store));
            f.stop().await;
            return;
        }
        if kind == "reverted" {
            *products.revert_on_prepare.lock().unwrap() = Some(applications[1]);
        }
        products.reject.store(is_rejected, Ordering::SeqCst);
        products.bad_receipt.store(needs_receipt, Ordering::SeqCst);
        products
            .lose_action_reply
            .store(kind == "lost-action", Ordering::SeqCst);
        let (left, right) = tokio::join!(authorize(&readonly), authorize(&readonly));
        let mut ids = vec![];
        for reply in [left, right] {
            let reply = reply.unwrap();
            assert_eq!(reply.status(), 200);
            let value: Value = reply.json().await.unwrap();
            ids.push(Uuid::parse_str(value["runId"].as_str().unwrap()).unwrap());
        }
        assert_eq!(ids[0], ids[1]);
        let child = ids[0];
        assert_ne!(child, b);
        assert_eq!(
            resolve(&readonly, "receipt-42").await.unwrap().status(),
            409
        );
        assert!(Worker::new(store.clone(), products.clone())
            .tick()
            .await
            .unwrap());
        // Drop the first worker after one job. The HTTP server keeps its
        // exclusive audit sink while a fresh worker resumes from PostgreSQL.
        let reopened = store.clone();
        products.changed.store(kind == "changed", Ordering::SeqCst);
        drain(&Worker::new(reopened.clone(), products.clone())).await;
        assert_eq!(
            reopened.status(b).await.unwrap().outcome.as_deref(),
            Some("review-timed-out")
        );
        let follow = reopened
            .inspect(b, &products.binding_digest_for(&short.workflow))
            .await
            .unwrap()
            .follow_up
            .unwrap();
        assert_eq!(
            serde_json::to_value(&follow).unwrap()["continuation"],
            json!(child)
        );
        assert_eq!(follow.resolved_at.is_some(), !(needs_receipt || is_changed));
        let completed = reopened.status(child).await.unwrap();
        assert_eq!(completed.workflow_revision, short.digest);
        assert_eq!(
            json!(completed.case_reference),
            json!({"label": "Application", "value": applications[1]})
        );
        // A linked run that stopped belongs to the office that authorised it.
        let held = is_changed || needs_receipt;
        assert_eq!(completed.office.as_deref(), held.then_some(office));
        let filter = registry_coordinator::store::RunListFilter {
            office: Some(office.into()),
            ..Default::default()
        };
        let actor = registry_coordinator::store::Actor {
            issuer: "https://issuer.example.invalid".into(),
            subject: "synthetic-operator".into(),
            client_id: "synthetic-operator-client".into(),
            operator: true,
        };
        let listed = reopened
            .list_owned_page(10, None, filter, &actor, &["permit-flow".into()])
            .await
            .unwrap();
        assert_eq!(
            listed.runs.iter().any(|run| run.run_id == child),
            held,
            "the office list holds the stopped linked run"
        );
        if is_changed {
            assert!(completed.outcome.is_none());
            assert_eq!(
                completed.failure_code.as_deref(),
                Some("target-conditions-mismatch")
            );
            if kind == "reverted" {
                let short_binding = products.binding_digest_for(&short.workflow);
                reopened.retry_same(child, &short_binding).await.unwrap();
                drain(&Worker::new(reopened.clone(), products.clone())).await;
                assert_eq!(
                    products
                        .reviewed_preparations
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|&&id| id == applications[1])
                        .count(),
                    1
                );
                let held_again = reopened.status(child).await.unwrap();
                assert!(held_again.outcome.is_none());
                assert_eq!(
                    held_again.failure_code.as_deref(),
                    Some("target-conditions-mismatch")
                );
            }
            assert_eq!(
                resolve(&readonly, "receipt-42").await.unwrap().status(),
                409
            );
            let cancel = http
                .post(format!("{origin}/v1/runs/{child}/cancel"))
                .bearer_auth(&operator)
                .json(&json!({"reasonCode":"request-withdrawn","operatorReference":"changed-7"}))
                .send()
                .await
                .unwrap();
            assert_eq!(cancel.status(), 200);
            assert_eq!(
                resolve(&readonly, "receipt-42").await.unwrap().status(),
                200
            );
            assert_eq!(
                reopened.status(b).await.unwrap().outcome.as_deref(),
                Some("review-timed-out")
            );
            assert!(reopened.doctor().await.unwrap().revisions.is_empty());
        } else if needs_receipt {
            assert!(completed.outcome.is_none());
            let held = reopened
                .inspect(child, &products.binding_digest_for(&short.workflow))
                .await
                .unwrap();
            assert_eq!(
                held.run.step,
                if is_rejected { "refuse" } else { "approve" }
            );
            assert!(!held.recovery.retry_allowed);
            if kind == "lost-action" {
                assert_eq!(held.run.state, "attention");
                assert_eq!(
                    held.run.failure_code.as_deref(),
                    Some("transport-uncertain")
                );
                assert!(held.run.next_due_at.is_none());
                assert!(json!(held.recovery).get("repeatableUntil").is_none());
            }
            assert_eq!(
                serde_json::to_value(&held.recovery).unwrap()["nextAction"],
                "reconcile"
            );
            assert_eq!(
                resolve(&readonly, "receipt-42").await.unwrap().status(),
                409
            );
            let retry = http
                .post(format!("{origin}/v1/runs/{child}/retry-same"))
                .bearer_auth(&operator)
                .json(&json!({"reasonCode":"response-lost"}))
                .send()
                .await
                .unwrap();
            assert_eq!(retry.status(), 409);
            assert!(reopened
                .retry_same(child, &products.binding_digest_for(&short.workflow))
                .await
                .is_err());
            let reconcile = || {
                http.post(format!("{origin}/v1/runs/{child}/reconcile"))
                    .bearer_auth(&operator)
                    .json(&json!({"reasonCode":"response-lost"}))
                    .send()
            };
            assert_eq!(reconcile().await.unwrap().status(), 409);
            f.admin.execute(&format!("UPDATE {}.runs SET deadline_at=clock_timestamp()-interval '1 second' WHERE run_id=$1", f.namespace),&[&child]).await.unwrap();
            products.bad_receipt.store(false, Ordering::SeqCst);
            assert_eq!(reconcile().await.unwrap().status(), 200);
            drain(&Worker::new(reopened.clone(), products.clone())).await;
            // The receipt proves the register effect. It cannot make the
            // continuation finish on time or discharge the office notice.
            let recovered = reopened.status(child).await.unwrap();
            assert_eq!(recovered.state, "expired");
            assert_eq!(recovered.failure_code.as_deref(), Some("deadline-reached"));
            assert!(recovered.outcome.is_none());
            assert!(!recovered.uncertain);
            {
                let writes = products.applied_writes.lock().unwrap();
                assert_eq!(writes.len(), 3);
                let last = writes.last().unwrap().operation_contract.as_ref().unwrap();
                assert_eq!(
                    last.action_id,
                    if is_rejected {
                        "refuse-application"
                    } else {
                        "approve-application"
                    }
                );
            }
            let after = reopened
                .inspect(b, &products.binding_digest_for(&short.workflow))
                .await
                .unwrap();
            let outstanding = after.follow_up.unwrap();
            assert!(outstanding.resolved_at.is_none());
            assert_eq!(
                serde_json::to_value(outstanding).unwrap()["noticeRequired"],
                true
            );
            assert_eq!(
                resolve(&operator, "receipt-42").await.unwrap().status(),
                403
            );
            assert_eq!(
                resolve(&readonly, "receipt-42").await.unwrap().status(),
                200
            );
            assert!(reopened
                .inspect(b, &products.binding_digest_for(&short.workflow))
                .await
                .unwrap()
                .follow_up
                .unwrap()
                .resolved_at
                .is_some());
            assert!(reopened.doctor().await.unwrap().revisions.is_empty());
        } else {
            assert_eq!(
                completed.outcome.as_deref(),
                Some(if matches!(kind, "approved" | "own-codes") {
                    "approved"
                } else {
                    "refused"
                })
            );
            assert!(reopened.doctor().await.unwrap().revisions.is_empty());
        }
        let retry: Value = authorize(&readonly).await.unwrap().json().await.unwrap();
        assert_eq!(retry["runId"], json!(child));
        let calls = products.calls.lock().unwrap();
        let count = |op| calls.iter().filter(|c| c.operation == op).count();
        assert_eq!(count(Operation::SubmitReviewRequest), 3);
        assert_eq!(
            count(Operation::InvokeBregAction),
            if is_changed { 2 } else { 3 }
        );
        assert_eq!(
            calls.iter().filter(|c| c.connection == "assessor").count(),
            if is_rejected { 2 } else { 3 }
        );
    }
    server.stop().await;
    drop((migration, store));
    f.stop().await;
}
