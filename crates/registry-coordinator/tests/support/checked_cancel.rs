// SPDX-License-Identifier: Apache-2.0
//! A person looked at the receiver of a command in doubt and ends the run. The
//! doubt stays, nothing goes out again, and nothing waits for its end.
use super::*;
use payout_receipt_answers::PAYOUT_RECEIPT_ANSWERS;
use registry_coordinator::{
    problem::ProblemCode,
    protocol::ReconciliationOutcome,
    store::{Checked, ExpectedCancel},
    CoordinatorError,
};

/// Answers a lookup and refuses to send. The lookup can change the run first.
#[derive(Default)]
struct Lookup {
    answer: Mutex<Option<ReconciliationOutcome>>,
    lookups: AtomicUsize,
    retries: Option<(Arc<Store>, Uuid)>,
}

impl Lookup {
    fn unresolved(code: &str) -> Self {
        Self::answering(ReconciliationOutcome::Unresolved { code: code.into() })
    }

    fn answering(answer: ReconciliationOutcome) -> Self {
        Self {
            answer: Mutex::new(Some(answer)),
            ..Self::default()
        }
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl AdapterSet for Lookup {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        panic!("{:?} was sent again", request.operation)
    }

    async fn reconcile(&self, _: &CallRequest, _: Option<&Value>) -> ReconciliationOutcome {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if let Some((store, run)) = &self.retries {
            store.retry_same(*run, "binding-a").await.expect("retry");
        }
        let answer = self.answer.lock().expect("answer").take();
        answer.expect("one expected lookup")
    }
}

/// The route of the inline project: one call and its end.
const SEND_ONCE: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:send-once">
  <process id="SendOnce" isExecutable="true">
    <startEvent id="Start"/>
    <serviceTask id="send"/>
    <endEvent id="done"/>
    <sequenceFlow id="Begin" sourceRef="Start" targetRef="send"/>
    <sequenceFlow id="Sent" sourceRef="send" targetRef="done"/>
  </process>
</definitions>"#;

/// A run whose command went out once and never got an answer.
struct InDoubt {
    harness: Harness,
    run: Uuid,
    step: String,
    generation: i64,
    attempt: i16,
}

impl InDoubt {
    async fn of(operation: &str) -> Self {
        let (project, input) = project_that_sends(operation);
        Self::of_project(project.path(), input).await
    }

    /// The same, with work for an office when the run ends without a result.
    /// Only a workflow whose route is a procedure can name an office.
    async fn with_an_office(operation: &str) -> Self {
        let (project, input) = project_that_sends(operation);
        let file = project.path().join("workflow.yaml");
        let text = std::fs::read_to_string(&file).expect("workflow");
        let mut authored: Value = serde_json::from_str(&text).expect("a JSON project");
        let workflow = authored["workflow"].as_object_mut().expect("a workflow");
        assert_eq!(workflow.remove("start"), Some(json!("send")));
        let mut bindings = workflow.remove("steps").expect("inline steps");
        let next = bindings["send"]
            .as_object_mut()
            .expect("send")
            .remove("next");
        assert_eq!(next, Some(json!("done")));
        workflow.extend([
            ("procedure".into(), json!("procedure.bpmn")),
            ("processId".into(), json!("SendOnce")),
            ("bindings".into(), bindings),
            (
                "workLists".into(),
                json!({"permits": {"label": "Permits office"}}),
            ),
            (
                "deadlineFollowUp".into(),
                json!({"office": "permits", "work": "Look whether the applicant was told."}),
            ),
        ]);
        std::fs::write(&file, authored.to_string()).expect("workflow");
        std::fs::write(project.path().join("procedure.bpmn"), SEND_ONCE).expect("procedure");
        Self::of_project(project.path(), input).await
    }

    async fn of_project(project: &Path, input: Value) -> Self {
        let (harness, run) = Self::before_the_send(project, input).await;
        let adapter = BlockingAdapter::new("lost");
        let stalled = stall_attempt(&harness, adapter).await;
        harness.lapse(run).await;
        stalled.abort();
        assert!(stalled.await.expect_err("stopped").is_cancelled());
        harness
            .drain(&Worker::new(
                harness.store.clone(),
                Arc::new(Lookup::default()),
            ))
            .await;
        Self::inspected(harness, run).await
    }

    /// An admitted run that stands at the command.
    async fn before_the_send(project: &Path, input: Value) -> (Harness, Uuid) {
        let harness = Harness::load(project).await;
        let run = harness.admit_with(input).await;
        if harness.store.status(run).await.expect("status").step == "open" {
            let opening = Worker::new(harness.store.clone(), ImmediateAdapter::new("unused"));
            assert!(opening.tick().await.expect("opening step"));
        }
        (harness, run)
    }

    /// What a person sees of a run whose command is in doubt.
    async fn inspected(harness: Harness, run: Uuid) -> Self {
        let status = harness.store.status(run).await.expect("status");
        assert!(status.uncertain);
        let (_, attempt, generation) = harness.job(run, &status.step).await;
        harness.capture.clear();
        Self {
            harness,
            run,
            step: status.step,
            generation,
            attempt,
        }
    }

    fn expected(&self, checked: Checked) -> ExpectedCancel {
        ExpectedCancel {
            step: self.step.clone(),
            generation: self.generation,
            held: false,
            checked: Some(checked),
            attempt: Some(self.attempt),
        }
    }

    /// `cancel --checked`. The answer is the state, or the code of the refusal.
    async fn cancel(&self, checked: Checked, adapters: &Lookup) -> Result<String, String> {
        self.cancel_as(&self.expected(checked), Some("binding-a"), adapters)
            .await
    }

    async fn cancel_as(
        &self,
        expected: &ExpectedCancel,
        binding: Option<&str>,
        adapters: &Lookup,
    ) -> Result<String, String> {
        let looked = reason(CoordinatorReasonCode::SettledOutOfBand);
        self.harness
            .store
            .cancel_checked(self.run, binding, &operator(), &looked, expected, adapters)
            .await
            .map(|status| status.state)
            .map_err(|error| error.code.to_string())
    }

    /// Save a definition that this version refuses, and hold the run for it.
    async fn refuse_definition(&self) {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use registry_platform_crypto::sealed_value::{seal, Context};
        let harness = &self.harness;
        let mut snapshot: Value =
            serde_json::from_str(&harness.definition.snapshot().expect("snapshot")).expect("JSON");
        snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
        let context = Context {
            domain: "registry-coordinator/state/v1",
            scope: &[&harness.namespace, &self.run.to_string(), "snapshot", ""],
            key_version: 1,
        };
        let bytes = serde_json::to_vec(&snapshot.to_string()).expect("bytes");
        let envelope = seal(&[0x11; 32], &context, &bytes).expect("seal");
        let sealed = json!({"sealedCoordinatorV1": STANDARD.encode(envelope)});
        let update = format!(
            "UPDATE {}.runs SET snapshot=$2,hold_code='definition-refused',held_at=clock_timestamp() WHERE run_id=$1",
            harness.namespace
        );
        let client = harness.client().await;
        let changed = client.execute(&update, &[&self.run, &sealed]).await;
        assert_eq!(changed.expect("hold"), 1);
    }

    /// Runs that keep a deployment from changing the connection of this one.
    async fn dependents(&self) -> i64 {
        let doctor = self.harness.store.doctor().await.expect("doctor");
        doctor.revisions.iter().map(|row| row.dependent_runs).sum()
    }

    async fn erased(&self) -> u64 {
        let cutoff = database_clock::retention_cutoff(&self.harness.client().await).await;
        self.harness
            .store
            .retain_terminal(cutoff, 10, &operator())
            .await
            .expect("retention")
    }

    /// Everything that a refused cancel must leave as it was.
    async fn standing(&self) -> (String, Option<String>, bool, (String, i16, i64)) {
        let status = self.harness.store.status(self.run).await.expect("status");
        let job = self.harness.job(self.run, &self.step).await;
        (status.state, status.failure_code, status.uncertain, job)
    }

    /// The run ended on the word of a person, and the doubt is still told.
    async fn assert_closed(&self, checked: &str) {
        let status = self.harness.store.status(self.run).await.expect("status");
        assert_eq!(status.state, "cancelled-after-effect");
        assert_eq!(status.failure_code.as_deref(), Some("receiver-checked"));
        assert!(status.uncertain, "nobody knows the result");
        assert_eq!(self.harness.job(self.run, &self.step).await.0, "expired");
        let told = story::assert_tells_the_state(&self.harness.store, self.run).await;
        let action = format!("operator-action {} > cancel ({checked})", self.step);
        let ended = format!(
            "ended {} > cancelled-after-effect (receiver-checked)",
            self.step
        );
        for line in [&action, &ended] {
            let times = told.iter().filter(|told| *told == line).count();
            assert_eq!(times, 1, "{line}: {told:?}");
        }
    }
}

/// The records of the journal about a cancel, each with its phase.
fn cancels(harness: &Harness) -> Vec<(String, Value)> {
    harness
        .capture
        .entries()
        .into_iter()
        .filter(|entry| entry["record"]["action"] == "cancel")
        .map(|entry| {
            let phase = entry["phase"].as_str().expect("phase").to_owned();
            (phase, entry["record"].clone())
        })
        .collect()
}

/// An Action has no receipt to look up, so its doubt closed a restored
/// deployment for good.
#[tokio::test]
async fn a_restored_run_in_doubt_ends_when_a_person_looked_and_the_hold_goes() {
    let doubt = InDoubt::of("breg.invoke-action/v1").await;
    let store = &doubt.harness.store;
    let restore = reason(CoordinatorReasonCode::DatabaseRestore);
    store
        .set_restore_hold(&operator(), &restore)
        .await
        .expect("hold");
    store
        .complete_execution_recovery(&operator(), &restore, true, true)
        .await
        .expect("attest");
    let silent = Lookup::default();
    let looked = reason(CoordinatorReasonCode::ReceiverRecovered);
    store
        .reconcile_owned(doubt.run, "binding-a", &operator(), &looked, &silent)
        .await
        .expect_err("no receipt lookup");
    store
        .retry_same_owned(doubt.run, "binding-a", &operator(), &looked)
        .await
        .expect_err("the hold stops a retry");
    let cancelled = store
        .cancel_owned(doubt.run, &operator(), &looked)
        .await
        .expect("a cancel is kept");
    assert_eq!(cancelled.state, "attention");
    let blocked = store
        .release_restore_hold(&operator(), &restore)
        .await
        .expect_err("the doubt holds the release");
    assert_eq!(blocked.code, "restore-unresolved");

    let ended = doubt.cancel(Checked::Receiver, &silent).await;
    assert_eq!(ended.as_deref(), Ok("cancelled-after-effect"));
    doubt.assert_closed("receiver").await;
    let status = store.status(doubt.run).await.expect("status");
    assert!(!status.restore_review_required);
    store
        .release_restore_hold(&operator(), &restore)
        .await
        .expect("nothing holds the release");
    assert_eq!(silent.lookups(), 0);
}

/// Every command that can be in doubt has this way out. An Evidence request is
/// the exception here, because only the native client can save its command.
#[tokio::test]
async fn every_command_in_doubt_can_be_closed_without_sending_it_again() {
    let mut closed = 0;
    for descriptor in descriptors() {
        let name = descriptor.id;
        let operation = Operation::from_catalog_id(name).expect("a catalogue operation");
        if !operation.has_dispatch_risk() || descriptor.product == "evidence" {
            continue;
        }
        let doubt = InDoubt::of(name).await;
        assert_eq!(doubt.dependents().await, 1, "{name}");
        assert_eq!(doubt.erased().await, 0, "{name}");
        let checked = if operation == Operation::RequestDisbursement {
            Checked::PaymentProvider
        } else {
            Checked::Receiver
        };
        let lookup = Lookup::unresolved("receipt-unresolved");
        doubt.harness.capture.clear();
        for _ in 0..2 {
            let ended = doubt.cancel(checked, &lookup).await;
            assert_eq!(ended.as_deref(), Ok("cancelled-after-effect"), "{name}");
        }
        doubt.assert_closed(checked.as_str()).await;
        let asked = usize::from(operation.supports_read_receipt());
        assert_eq!(lookup.lookups(), asked, "{name}");
        let records = cancels(&doubt.harness);
        let phases: Vec<_> = records.iter().map(|(phase, _)| phase.as_str()).collect();
        assert_eq!(phases, ["request", "response", "request", "response"]);
        assert_eq!(records[0].1["checked"], checked.as_str(), "{name}");
        assert_eq!(records[0].1["reasonCode"], "settled-out-of-band");
        assert_eq!(records[0].1["operatorReference"], "synthetic-lapse");
        // The journal outlives the case, so it says which command this was.
        assert_eq!(records[0].1["generation"], doubt.generation, "{name}");
        assert_eq!(records[0].1["attempt"], doubt.attempt, "{name}");
        assert!(records[0].1["stepRef"].is_string(), "{name}");
        assert_eq!(records[1].1["step"], doubt.step.as_str(), "{name}");
        assert_eq!(records[1].1["operation"], name);
        assert!(records[1].1["connection"].is_string(), "{name}");
        let kept = Value::from_iter(records.iter().map(|(_, record)| record.clone())).to_string();
        for value in [every_command::ID, "synthetic@example.invalid"] {
            assert!(!kept.contains(value), "{name}: {value}");
        }

        let inspected = doubt
            .harness
            .store
            .inspect(doubt.run, "binding-a")
            .await
            .expect("inspect");
        let effects = serde_json::to_value(&inspected.effects).expect("effects");
        let told = effects
            .as_array()
            .expect("effects")
            .iter()
            .find(|effect| effect["step"] == doubt.step.as_str());
        assert_eq!(told.expect("the effect")["state"], "unknown", "{name}");

        let worker = Worker::new(doubt.harness.store.clone(), Arc::new(Lookup::default()));
        assert!(!worker.tick().await.expect("nothing is due"), "{name}");
        assert_eq!(doubt.dependents().await, 0, "{name}");
        assert_eq!(doubt.erased().await, 1, "{name}");
        closed += 1;
    }
    assert!(closed >= 20, "the catalogue has {closed} such operations");
}

/// A payout costs money. So the Adapter must have answered, and the word that
/// ends a letter does not end a payout.
#[tokio::test]
async fn a_payout_ends_only_when_the_adapter_answered_and_the_provider_was_checked() {
    let payout = "payments.request-disbursement/v1";
    let (looked_up, not_asked): (Vec<_>, Vec<_>) = PAYOUT_RECEIPT_ANSWERS
        .iter()
        .partition(|(_, _, looked_up)| *looked_up);
    for (answer, code, _) in looked_up {
        let doubt = InDoubt::of(payout).await;
        let lookup = Lookup::unresolved(code);
        let ended = doubt.cancel(Checked::PaymentProvider, &lookup).await;
        assert_eq!(ended.as_deref(), Ok("cancelled-after-effect"), "{answer:?}");
        doubt.assert_closed("payment-provider").await;
        assert_eq!(lookup.lookups(), 1);
        // The word that ended it is the only one that a repeat may give.
        let other = doubt.cancel(Checked::Receiver, &lookup).await;
        assert_eq!(other, Err("cancel-refused".into()), "{answer:?}");
    }

    let doubt = InDoubt::of(payout).await;
    let before = doubt.standing().await;
    let refusal = Err("cancel-refused".to_owned());
    let silent = Lookup::default();
    assert_eq!(doubt.cancel(Checked::Receiver, &silent).await, refusal);
    for (answer, code, _) in not_asked {
        let lookup = Lookup::unresolved(code);
        let ended = doubt.cancel(Checked::PaymentProvider, &lookup).await;
        assert_eq!(ended, refusal, "{answer:?}");
        assert_eq!(lookup.lookups(), 1);
    }
    // Nothing says whom to ask, or the address of the Adapter changed.
    let expected = doubt.expected(Checked::PaymentProvider);
    for binding in [None, Some("binding-b")] {
        let answer = doubt.cancel_as(&expected, binding, &silent).await;
        assert_eq!(answer, refusal, "{binding:?}");
    }
    assert_eq!(silent.lookups(), 0);
    assert_eq!(doubt.standing().await, before);
    assert_eq!(doubt.dependents().await, 1);

    let answer = doubt
        .cancel(Checked::PaymentProvider, &accepted_payout())
        .await;
    assert_eq!(answer, refusal, "the payout was accepted");
    assert_settled_and_finishes(&doubt).await;
}

/// The Adapter has the receipt of the payout.
fn accepted_payout() -> Lookup {
    Lookup::answering(ReconciliationOutcome::Confirmed(json!({
        "disbursementId": "00000000-0000-4000-8000-000000000302",
        "instructionRecordId": every_command::ID,
        "instructionId": "00000000-0000-4000-8000-000000000301",
        "instructionVersion": 1,
        "bindingRevision": "sha256:synthetic-g2p-binding",
        "simulation": true
    })))
}

/// Without its definition the saved command of a held run says whom to ask. A
/// receipt cannot settle the step there, because nothing knows the next one.
#[tokio::test]
async fn the_adapter_is_asked_about_a_payout_of_a_held_run() {
    let payout = "payments.request-disbursement/v1";
    let refusal = Err("cancel-refused".to_owned());
    let held = |doubt: &InDoubt| ExpectedCancel {
        held: true,
        ..doubt.expected(Checked::PaymentProvider)
    };
    let doubt = InDoubt::of(payout).await;
    doubt.refuse_definition().await;
    let before = doubt.standing().await;
    let hidden = Lookup::unresolved("observation-refused");
    let answer = doubt.cancel_as(&held(&doubt), None, &hidden).await;
    assert_eq!((answer, hidden.lookups()), (refusal.clone(), 1));
    assert_eq!(doubt.standing().await, before);
    let no_receipt = Lookup::unresolved("receipt-unresolved");
    let answer = doubt.cancel_as(&held(&doubt), None, &no_receipt).await;
    assert_eq!(answer.as_deref(), Ok("cancelled-after-effect"));
    assert_eq!(no_receipt.lookups(), 1);
    doubt.assert_closed("payment-provider").await;

    let doubt = InDoubt::of(payout).await;
    doubt.refuse_definition().await;
    let before = doubt.standing().await;
    let answer = doubt
        .cancel_as(&held(&doubt), None, &accepted_payout())
        .await;
    assert_eq!(answer, refusal, "the payout was accepted");
    assert_eq!(doubt.standing().await, before);

    // The way that the refusal names.
    let store = &doubt.harness.store;
    let looked = reason(CoordinatorReasonCode::SettledOutOfBand);
    let plain = ExpectedCancel {
        checked: None,
        attempt: None,
        ..held(&doubt)
    };
    let ended = store
        .cancel_owned_if(doubt.run, &operator(), &looked, Some(&plain))
        .await
        .expect("a cancel ends the held run");
    assert_eq!(ended.state, "cancelled-after-effect");
    let refused = CoordinatorError::new("still-held", "held");
    store
        .reconcile_ended(doubt.run, &operator(), &looked, &accepted_payout(), refused)
        .await
        .expect("the receipt");
    let (state, _, uncertain, job) = doubt.standing().await;
    assert_eq!(state, "cancelled-after-effect");
    assert!(!uncertain);
    assert_eq!(job.0, "delivered");
}

/// The receipt settled the step, so the run goes on and is not cancelled.
async fn assert_settled_and_finishes(doubt: &InDoubt) {
    let settled = doubt.standing().await;
    assert!(!settled.2, "{settled:?}");
    assert_eq!(settled.3 .0, "delivered");
    let worker = Worker::new(doubt.harness.store.clone(), Arc::new(Lookup::default()));
    doubt.harness.drain(&worker).await;
    let status = doubt.harness.store.status(doubt.run).await.expect("status");
    assert_eq!(status.state, "finished");
}

/// The person looked, so for every other command a receiver that gives no
/// answer, or a new address, does not keep the run open.
#[tokio::test]
async fn a_message_ends_without_an_answer_and_goes_on_with_a_receipt() {
    let message = "messaging.submit-message/v1";
    for binding in [None, Some("binding-b"), Some("binding-a")] {
        let doubt = InDoubt::of(message).await;
        let lookup = Lookup::unresolved("observation-unavailable");
        let expected = doubt.expected(Checked::Receiver);
        let ended = doubt.cancel_as(&expected, binding, &lookup).await;
        assert_eq!(
            ended.as_deref(),
            Ok("cancelled-after-effect"),
            "{binding:?}"
        );
        let asked = usize::from(binding == Some("binding-a"));
        assert_eq!(lookup.lookups(), asked, "{binding:?}");
        doubt.assert_closed("receiver").await;
        assert_eq!(doubt.dependents().await, 0);
    }

    let doubt = InDoubt::of(message).await;
    let CallOutcome::Success(receipt) = response(Operation::SubmitMessage, "unused") else {
        unreachable!()
    };
    let found = Lookup::answering(ReconciliationOutcome::Confirmed(receipt.clone()));
    let answer = doubt.cancel(Checked::Receiver, &found).await;
    assert_eq!(answer, Err("cancel-refused".into()));
    assert_settled_and_finishes(&doubt).await;

    // A receipt that turns up after the end still clears the doubt.
    let doubt = InDoubt::of(message).await;
    let missing = Lookup::unresolved("receipt-unresolved");
    doubt
        .cancel(Checked::Receiver, &missing)
        .await
        .expect("end");
    let late = Lookup::answering(ReconciliationOutcome::Confirmed(receipt));
    let recovered = reason(CoordinatorReasonCode::ReceiverRecovered);
    doubt
        .harness
        .store
        .reconcile_owned(doubt.run, "binding-a", &operator(), &recovered, &late)
        .await
        .expect("the receipt");
    let (state, _, uncertain, job) = doubt.standing().await;
    assert_eq!(state, "cancelled-after-effect");
    assert!(!uncertain);
    assert_eq!(job.0, "delivered");
}

#[tokio::test]
async fn a_cancel_that_does_not_fit_what_was_inspected_changes_nothing() {
    let doubt = InDoubt::of("messaging.submit-message/v1").await;
    let store = &doubt.harness.store;
    let before = doubt.standing().await;
    let silent = Lookup::default();
    let right = doubt.expected(Checked::Receiver);
    let refusal = Err("cancel-refused".to_owned());
    for wrong in [
        ExpectedCancel {
            generation: right.generation + 1,
            ..right.clone()
        },
        ExpectedCancel {
            attempt: Some(doubt.attempt + 1),
            ..right.clone()
        },
        ExpectedCancel {
            attempt: None,
            ..right.clone()
        },
        ExpectedCancel {
            step: "done".into(),
            ..right.clone()
        },
        ExpectedCancel {
            held: true,
            ..right.clone()
        },
        ExpectedCancel {
            checked: Some(Checked::PaymentProvider),
            ..right.clone()
        },
    ] {
        let answer = doubt.cancel_as(&wrong, Some("binding-a"), &silent).await;
        assert_eq!(answer, refusal, "{wrong:?}");
    }
    let looked = reason(CoordinatorReasonCode::SettledOutOfBand);
    let without_reference = CoordinatorReason {
        operator_reference: None,
        ..looked.clone()
    };
    let requester = Actor {
        operator: false,
        ..operator()
    };
    for (who, why) in [(operator(), &without_reference), (requester, &looked)] {
        store
            .cancel_checked(doubt.run, Some("binding-a"), &who, why, &right, &silent)
            .await
            .expect_err("an operator with a reference");
    }
    assert_eq!(silent.lookups(), 0);
    assert_eq!(doubt.standing().await, before);

    // The run is retried while the service is asked. What was inspected is
    // gone. A retried run keeps its state until the first new attempt ends.
    let meanwhile = Lookup {
        retries: Some((store.clone(), doubt.run)),
        ..Lookup::unresolved("receipt-unresolved")
    };
    let answer = doubt.cancel(Checked::Receiver, &meanwhile).await;
    assert_eq!(answer, refusal);
    let (state, _, _, job) = doubt.standing().await;
    assert_eq!(
        (state.as_str(), job.0.as_str(), job.2),
        ("attention", "pending", right.generation + 1)
    );
}

/// A service that was reached and gave no usable answer, such as a 503.
struct Unanswered;

#[async_trait]
impl AdapterSet for Unanswered {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, _: &CallRequest) -> CallOutcome {
        CallOutcome::UncertainRetryable {
            code: "external-unavailable".into(),
            retry_after: None,
        }
    }
}

/// Coordinator repeats some commands by itself. That raises the attempt and not
/// the generation, so a look from before the repeat closes nothing.
#[tokio::test]
async fn a_look_from_before_the_last_send_closes_nothing() {
    for operation in ["external.command/v1", "service.invoke-function/v1"] {
        let (project, input) = project_that_sends(operation);
        let (harness, run) = InDoubt::before_the_send(project.path(), input).await;
        let worker = Worker::new(harness.store.clone(), Arc::new(Unanswered));
        assert!(worker.tick().await.expect("the first send"));
        let mut doubt = InDoubt::inspected(harness, run).await;
        let before = doubt.standing().await;
        assert_eq!(
            (before.0.as_str(), before.3 .0.as_str()),
            ("running", "pending")
        );

        doubt.harness.make_retry_due(run).await;
        assert!(worker.tick().await.expect("the repeat"), "{operation}");
        let after = doubt.standing().await;
        assert_eq!(after.3 .2, doubt.generation, "{operation}");
        assert_eq!(after.3 .1, doubt.attempt + 1, "{operation}");
        let silent = Lookup::default();
        let answer = doubt.cancel(Checked::Receiver, &silent).await;
        assert_eq!(answer, Err("cancel-refused".into()), "{operation}");
        assert_eq!(doubt.standing().await, after, "{operation}");

        // Another repeat is due, and the look covers what was sent so far.
        doubt.attempt += 1;
        let answer = doubt.cancel(Checked::Receiver, &silent).await;
        assert_eq!(answer.as_deref(), Ok("cancelled-after-effect"));
        doubt.assert_closed("receiver").await;
        doubt.harness.make_retry_due(run).await;
        assert!(!worker.tick().await.expect("nothing is due"), "{operation}");
        assert_eq!(silent.lookups(), 0);
    }
}

/// `retry-same` sets the attempt to zero until the command goes out. A look in
/// between covers what was sent so far, and not the send that follows.
#[tokio::test]
async fn a_look_after_a_retry_covers_only_what_was_sent_before_it() {
    for sent_again in [false, true] {
        let doubt = InDoubt::of("messaging.submit-message/v1").await;
        let store = doubt.harness.store.clone();
        store
            .retry_same(doubt.run, "binding-a")
            .await
            .expect("retry");
        let mut doubt = InDoubt::inspected(doubt.harness, doubt.run).await;
        assert_eq!(doubt.attempt, 0);
        if sent_again {
            let worker = Worker::new(store, Arc::new(Unanswered));
            assert!(worker.tick().await.expect("the retry goes out"));
            let after = doubt.standing().await;
            let silent = Lookup::default();
            let answer = doubt.cancel(Checked::Receiver, &silent).await;
            assert_eq!(answer, Err("cancel-refused".into()));
            assert_eq!(doubt.standing().await, after);
            doubt.attempt = 1;
        }
        let lookup = Lookup::unresolved("receipt-unresolved");
        let answer = doubt.cancel(Checked::Receiver, &lookup).await;
        assert_eq!(answer.as_deref(), Ok("cancelled-after-effect"));
        doubt.assert_closed("receiver").await;
    }
}

#[tokio::test]
async fn only_a_doubt_whose_attempt_has_ended_can_be_closed() {
    let harness = Harness::new(MUTATION_WORKFLOW).await;
    let run = harness.admit().await;
    let (_, attempt, generation) = harness.job(run, "send").await;
    let mut doubt = InDoubt {
        generation,
        attempt,
        step: "send".into(),
        harness,
        run,
    };
    let silent = Lookup::default();
    let refusal = Err("cancel-refused".to_owned());
    let answer = doubt.cancel(Checked::Receiver, &silent).await;
    assert_eq!(answer, refusal, "nothing was sent");

    let adapter = BlockingAdapter::new("slow");
    let sending = stall_attempt(&doubt.harness, adapter.clone()).await;
    (_, doubt.attempt, doubt.generation) = doubt.harness.job(run, "send").await;
    // The attempt already has its number, so a look from now would still fit
    // when it ended. The refusal has to ask for another one.
    let looked = reason(CoordinatorReasonCode::SettledOutOfBand);
    let expected = doubt.expected(Checked::Receiver);
    let running = doubt
        .harness
        .store
        .cancel_checked(run, None, &operator(), &looked, &expected, &silent)
        .await
        .expect_err("the attempt still runs");
    assert_eq!(running.code, "cancel-refused");
    for told in [
        running.message.as_str(),
        ProblemCode::RunCancelRefused.detail(),
    ] {
        assert!(told.contains("look at the receiver again"), "{told}");
    }
    adapter.release.add_permits(1);
    assert!(sending.await.expect("worker").expect("tick"));
    assert_eq!(doubt.standing().await.3 .0, "delivered");
    assert_eq!(silent.lookups(), 0);
}

/// The office gets its work once and can close it although the result stays
/// unknown. Until then the run counts as open.
#[tokio::test]
async fn the_office_of_a_closed_doubt_gets_its_work_once_and_can_end_it() {
    let doubt = InDoubt::with_an_office("breg.invoke-action/v1").await;
    let store = &doubt.harness.store;
    let settled = reason(CoordinatorReasonCode::SettledOutOfBand);
    let silent = Lookup::default();
    for _ in 0..2 {
        doubt
            .cancel(Checked::Receiver, &silent)
            .await
            .expect("end the run");
    }
    let told = story::story(store, doubt.run).await;
    let opened = told.iter().filter(|line| line.starts_with("work-opened "));
    assert_eq!(opened.count(), 1, "{told:?}");
    doubt.assert_closed("receiver").await;
    assert_eq!(doubt.dependents().await, 1);
    assert_eq!(doubt.erased().await, 0);

    store
        .resolve_follow_up_owned(doubt.run, &operator(), &settled)
        .await
        .expect("the office closes its work");
    assert_eq!(doubt.dependents().await, 0);
    assert_eq!(doubt.erased().await, 1);
}
