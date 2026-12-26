// SPDX-License-Identifier: Apache-2.0
//! Owned access, cancellation, observation and custody maintenance.
use super::{held::RECEIVER_CHECKED, *};
use crate::{
    access::invalid_context,
    definition::{ActingFor, PartyInput, Workflow},
    protocol::{AdapterSet, ReceiptCheck, ReconciliationOutcome},
    reason::{validate_reason, CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    runtime::{ConnectionConfig, RuntimeConfig},
};
use registry_platform_audit::AuditRequest;
use registry_platform_authcommon::FailedCheck;
use registry_platform_oidc::call_context::{CallContextVerificationError, VerifiedCallContext};
use serde_json::json;
use std::{collections::HashMap, future::Future, sync::OnceLock};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorStatus {
    pub revisions: Vec<RevisionStatus>,
    pub database_id: String,
    pub schema_version: i32,
    pub restore_hold: bool,
    pub admissions_hold: bool,
    pub restore_review_required: i64,
    pub audit_ready: bool,
    pub states: BTreeMap<String, i64>,
    pub uncertain: i64,
    pub oldest_due_at: Option<DateTime<Utc>>,
    /// Terminal payloads that are safe to erase once the operator's cutoff passes.
    pub terminal_payloads: i64,
    pub oldest_terminal_payload_at: Option<DateTime<Utc>>,
    pub proposal_waits_by_turn: ProposalWaitsByTurn,
    /// Live runs whose retained definition this version does not restore.
    pub held_run_count: i64,
    /// The first of those runs by run id, at most [`HELD_RUNS_LISTED`].
    pub held_runs: Vec<HeldRun>,
    /// The processes that serve this deployment, or `None` when not known.
    pub processes: Option<Vec<ServingProcess>>,
    /// The newest saved send came from another database. `None` when that is
    /// not known.
    pub last_send_from_another_database: Option<bool>,
}

/// The audit action for a hold that a start lifts.
const DEFINITION_HOLD_LIFTED: &str = "definition-hold-lifted";

/// The audit action for a restore hold that a start places.
const RESTORE_HOLD_AT_START: &str = "restore-hold-at-start";

/// Who places the hold at a start. It is no operator, so every command of an
/// operator refuses it.
fn held_start_actor() -> Actor {
    Actor {
        issuer: "urn:registrystack:coordinator:held-start".into(),
        subject: "held-start".into(),
        client_id: "held-start".into(),
        operator: false,
    }
}

/// The most held runs one doctor report lists.
pub const HELD_RUNS_LISTED: usize = 100;

/// A live run held because this version does not restore its retained
/// definition. Nothing runs for it; every other run continues.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldRun {
    pub run_id: Uuid,
    pub workflow: String,
    pub workflow_revision: String,
    /// Always `definition-refused`.
    pub reason: &'static str,
    /// The restore finding, for example `definition.review-request-not-run-owned`.
    pub finding_code: String,
    pub advice: &'static str,
}

impl HeldRun {
    fn new(
        run_id: Uuid,
        workflow: String,
        workflow_revision: String,
        finding: &CoordinatorError,
    ) -> Self {
        Self {
            run_id,
            workflow,
            workflow_revision,
            reason: DEFINITION_REFUSED,
            finding_code: finding.code.clone(),
            advice: HELD_RUN_ADVICE,
        }
    }
}

const LIVE_BINDING_ADVICE: &str = "a live run requires its original connections; restore those bindings before normal serving or apply, or start --recovery-only to investigate without admissions or dispatch. An attemptTimeoutMilliseconds below 2000 or a maximumResponseBytes below 65536 belongs to an external-http or service-function connection";

/// The most run IDs one live-binding refusal lists.
const LISTED_CONFLICTS: usize = 20;

/// Live runs whose original connections the runtime no longer matches.
#[derive(Default)]
struct BindingConflicts {
    total: usize,
    listed: Vec<Uuid>,
    workflows: std::collections::BTreeMap<String, WorkflowConflicts>,
}

/// The conflicting runs of one workflow, and the connections it uses. A run
/// keeps one digest over all of them, so which one changed is not known.
#[derive(Default, Serialize)]
struct WorkflowConflicts {
    runs: usize,
    connections: std::collections::BTreeSet<String>,
}

impl BindingConflicts {
    fn add(&mut self, run: Uuid, workflow: &crate::definition::Workflow) {
        let conflicts = self.workflows.entry(workflow.id.clone()).or_default();
        conflicts.runs += 1;
        conflicts
            .connections
            .extend(workflow.connections.keys().cloned());
        self.total += 1;
        if self.listed.len() < LISTED_CONFLICTS {
            self.listed.push(run);
        }
    }

    /// The run IDs are report members, not text: only the operator's command
    /// line shows them. The service log and HTTP answers carry the text alone.
    fn refuse_any(self) -> Result<()> {
        if self.total == 0 {
            return Ok(());
        }
        Err(
            refused("live-binding-conflict", LIVE_BINDING_ADVICE).with_members(json!({
                "conflictingRuns": {
                    "total": self.total, "runIds": self.listed, "workflows": self.workflows
                }
            })),
        )
    }
}

/// BReg Proposal waits counted by the turn their last answered read showed,
/// from stored rows only. `unobserved` waits have had no answered read yet.
#[derive(Serialize)]
pub struct ProposalWaitsByTurn {
    pub party: i64,
    pub official: i64,
    pub nobody: i64,
    pub unobserved: i64,
}

/// The bound the authenticator already puts on every identity it admits.
fn bounded_identity(actor: &Actor) -> Result<()> {
    if [&actor.issuer, &actor.subject, &actor.client_id]
        .iter()
        .any(|v| v.is_empty() || v.len() > 512)
    {
        return Err(refused(
            "access.denied",
            "verified bounded caller identity is required",
        )
        .failing(FailedCheck::AccessProfile));
    }
    Ok(())
}

impl ActingForPair {
    fn valid_subject(subject: &str) -> bool {
        (1..=512).contains(&subject.len()) && subject.bytes().all(|byte| byte.is_ascii_graphic())
    }

    fn starter(caller: &Actor, party: &PartyInput, input: &Value) -> Option<Self> {
        if !Self::valid_subject(&caller.subject) {
            return None;
        }
        let value = input.pointer(&party.input)?.as_str()?;
        let party = Uuid::parse_str(value).ok()?;
        if party.is_nil() || party.to_string() != value {
            return None;
        }
        Some(Self {
            issuer: caller.issuer.clone(),
            subject: caller.subject.clone(),
            party,
            basis: ActingForBasis::Starter,
        })
    }

    fn for_start(
        definition: &Definition,
        caller: &Actor,
        input: &Value,
        context: Option<&VerifiedCallContext>,
        runtime: Option<&RuntimeConfig>,
    ) -> Result<Option<Self>> {
        // Resolve the pair once at admission. Recovery uses the sealed pair.
        let workflow = &definition.workflow;
        match &workflow.acting_for {
            None => Ok(None),
            Some(ActingFor::Starter { party }) => Self::starter(caller, party, input)
                .map(Some)
                .ok_or_else(|| {
                    refused(
                        "request.acting-for-invalid",
                        "a starter requires a visible ASCII subject and a canonical party UUID",
                    )
                }),
            Some(ActingFor::Context {}) => Self::from_context(workflow, context, runtime),
        }
    }

    pub(super) fn validate_admission(workflow: &Workflow, pair: Option<&Self>) -> Result<()> {
        if workflow.party_targets().next().is_none() {
            return Ok(());
        }
        match (&workflow.acting_for, pair.map(|pair| pair.basis)) {
            (Some(ActingFor::Starter { .. }), Some(ActingForBasis::Starter))
            | (Some(ActingFor::Context {}), Some(ActingForBasis::Context)) => Ok(()),
            _ => Err(refused(
                "admission-invalid",
                "party calls require a verified pair from the declared source",
            )),
        }
    }

    fn from_context(
        workflow: &Workflow,
        context: Option<&VerifiedCallContext>,
        runtime: Option<&RuntimeConfig>,
    ) -> Result<Option<Self>> {
        let mut targets = workflow.party_targets().peekable();
        // The verifier admits person subjects only via a page.
        let Some((person, selection)) = context
            .filter(|_| targets.peek().is_some())
            .and_then(|c| c.person().zip(c.acting_for.as_ref()))
        else {
            return Err(refused(
                "call-context.required",
                "this workflow requires a verified call context with a party",
            )
            .failing(FailedCheck::CredentialMissing)
            .with_remedy(Some(crate::problem::CALL_CONTEXT_REQUIRED_PROBLEM)));
        };
        if !Self::valid_subject(&person.subject) {
            return Err(refused(
                "request.acting-for-invalid",
                "acting for a party requires a visible ASCII subject of 1 to 512 bytes",
            ));
        }
        for target in targets {
            if !matches!(
                runtime.and_then(|r| r.connections.get(target)),
                Some(ConnectionConfig::Breg(binding)) if binding.authorization.resource == selection.register
            ) {
                return Err(invalid_context(
                    CallContextVerificationError::ActingForRegisterMismatch,
                ));
            }
        }
        Ok(Some(Self {
            issuer: person.sign_in_issuer.clone(),
            subject: person.subject.clone(),
            party: Uuid::parse_str(&selection.party)
                .ok()
                .filter(|party| !party.is_nil())
                .ok_or_else(|| invalid_context(CallContextVerificationError::MalformedClaims))?,
            basis: ActingForBasis::Context,
        }))
    }
}

/// What the journal says of an action beside who, which run and why. It never
/// has a value of a case.
#[derive(Default)]
pub(super) struct Named {
    /// Written before anything changes.
    pub(super) before: Vec<(&'static str, Value)>,
    /// Known only after the run was read, also when the action is then refused.
    pub(super) learned: OnceLock<Vec<(&'static str, Value)>>,
}

impl Store {
    pub fn audit_writer(&self) -> AuditWriter {
        self.security.audit.clone()
    }
    pub(super) fn owner(&self, actor: &Actor) -> Result<String> {
        bounded_identity(actor)?;
        Ok(self.security.keys.commitment(
            "owner",
            &[
                self.security.database_id.as_bytes(),
                actor.issuer.as_bytes(),
                actor.subject.as_bytes(),
                actor.client_id.as_bytes(),
            ],
        ))
    }
    pub(super) async fn authorize_run(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        actor: &Actor,
    ) -> Result<()> {
        self.verify_transaction(tx).await.map_err(unavailable)?;
        let owner = self.owner(actor)?;
        if tx
            .query_opt(
                &format!(
                    "SELECT 1 FROM {}.runs WHERE run_id=$1 AND (owner_hash=$2 OR $3)",
                    self.namespace
                ),
                &[&run, &owner, &actor.operator],
            )
            .await
            .map_err(unavailable)?
            .is_none()
        {
            return Err(refused("run-absent", "run was not found"));
        }
        Ok(())
    }
    pub(super) fn operator(actor: &Actor) -> Result<()> {
        if !actor.operator {
            return Err(refused(
                "access.denied",
                "this operation requires the configured operator policy",
            )
            .failing(FailedCheck::Operation));
        }
        Ok(())
    }
    /// The keyed hash the activation ledger records for an operator
    /// reference, scoped to one activation so the same reference never links
    /// two activations.
    pub fn activation_operator_reference_hash(
        &self,
        activation_id: Uuid,
        reference: &OperatorReference,
    ) -> String {
        self.security
            .audit_profile
            .key_hasher()
            .audit_reference_hash(
                "coordinator-activation-operator-reference-v1",
                &activation_id.to_string(),
                reference.as_str(),
            )
            .expect("static audit class and nonempty reference")
    }
    pub(super) fn reference(&self, class: &str, value: &str) -> String {
        self.security
            .audit_profile
            .key_hasher()
            .audit_reference_hash(class, &self.security.database_id, value)
            .expect("static audit class and nonempty reference")
    }
    async fn audit_begin(
        &self,
        action: &str,
        actor: &Actor,
        run: Option<Uuid>,
        reason: Option<&CoordinatorReason>,
        named: &Named,
    ) -> Result<AuditRequest> {
        let owner = self.owner(actor)?;
        let mut record = json!({"action":action,"actorRef":self.reference("actor-v1",&owner),"runRef":run.map(|r|self.reference("run-v1",&r.to_string()))});
        if let Some(reason) = reason {
            reason.name_in(&mut record);
        }
        for (member, value) in &named.before {
            record[*member] = value.clone();
        }
        if let Some(context) = crate::access::take_call_context_audit(&self.security.audit_profile)?
        {
            record["callContext"] = json!(context);
        }
        self.security
            .audit
            .begin(
                AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                record,
                json!({"action":action,"outcome":"unknown"}),
            )
            .await
            .map_err(|_| refused("audit-unavailable", "durable audit is unavailable"))
    }
    pub(crate) async fn audited<T>(
        &self,
        action: &str,
        actor: &Actor,
        run: Option<Uuid>,
        reason: Option<&CoordinatorReason>,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.audited_naming(action, actor, run, reason, &Named::default(), work)
            .await
    }

    /// `audited` for a person who takes something upon themselves: the code that
    /// holds a send, or where they looked before a cancel. The journal says it
    /// before anything changes, and at the end what it was about.
    pub(super) async fn audited_naming<T>(
        &self,
        action: &str,
        actor: &Actor,
        run: Option<Uuid>,
        reason: Option<&CoordinatorReason>,
        named: &Named,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let request = self.audit_begin(action, actor, run, reason, named).await?;
        let result = work.await;
        let mut record =
            json!({"action":action,"outcome":if result.is_ok(){"accepted"}else{"unknown"}});
        for (member, value) in named.learned.get().into_iter().flatten() {
            record[*member] = value.clone();
        }
        request.finish(record).await.map_err(|_|refused("audit-response-unavailable","the operation may have completed; recover its original identity before trying again"))?;
        result
    }

    pub async fn admit_owned(
        &self,
        definition: &Definition,
        input: Value,
        actor: &Actor,
        key: &str,
        binding: &str,
    ) -> Result<Uuid> {
        self.admit_owned_with_binding(
            definition,
            input,
            actor,
            None,
            key,
            std::future::ready(Ok(binding)),
            None,
            &definition.digest,
        )
        .await
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    pub async fn admit_runtime_owned(
        &self,
        definition: &Definition,
        input: Value,
        actor: &Actor,
        key: &str,
        binding: &str,
        runtime: &crate::runtime::RuntimeConfig,
        expected_revision: &str,
    ) -> Result<Uuid> {
        self.admit_owned_with_binding(
            definition,
            input,
            actor,
            None,
            key,
            std::future::ready(Ok(binding)),
            Some(runtime),
            expected_revision,
        )
        .await
    }

    // Keep refusals inside the admission audit. Only resolve the served
    // binding (including its database checks) once the pair is established.
    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    pub(crate) async fn admit_owned_with_binding<B: AsRef<str>>(
        &self,
        definition: &Definition,
        input: Value,
        actor: &Actor,
        context: Option<&VerifiedCallContext>,
        key: &str,
        binding: impl Future<Output = Result<B>>,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
    ) -> Result<Uuid> {
        self.admit_owned_with_binding_inner(
            definition,
            input,
            actor,
            context,
            key,
            binding,
            runtime,
            expected_revision,
        )
        .await
        .map(|(run, _)| run)
    }

    /// Admit an owned run and return its `RunStatus`. On a fresh insert,
    /// returns the status constructed from the committed admission values while
    /// preserving the `"status"` audit pair and skipping the trailing read-only
    /// transaction and snapshot decryption. On an idempotent replay, reads
    /// `status_owned` so progressed state and `terminal_output` are preserved.
    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    pub(crate) async fn admit_owned_with_binding_status<B: AsRef<str>>(
        &self,
        definition: &Definition,
        input: Value,
        actor: &Actor,
        context: Option<&VerifiedCallContext>,
        key: &str,
        binding: impl Future<Output = Result<B>>,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
    ) -> Result<RunStatus> {
        let (run, fresh_status) = self
            .admit_owned_with_binding_inner(
                definition,
                input,
                actor,
                context,
                key,
                binding,
                runtime,
                expected_revision,
            )
            .await?;
        match fresh_status {
            Some(status) => {
                self.audited("status", actor, Some(run), None, async move { Ok(status) })
                    .await
            }
            None => self.status_owned(run, actor).await,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    async fn admit_owned_with_binding_inner<B: AsRef<str>>(
        &self,
        definition: &Definition,
        input: Value,
        actor: &Actor,
        context: Option<&VerifiedCallContext>,
        key: &str,
        binding: impl Future<Output = Result<B>>,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
    ) -> Result<(Uuid, Option<RunStatus>)> {
        // Check the signed register before the request record consumes the
        // context. Return the refusal inside the audit pair, before binding.
        let pair = ActingForPair::for_start(definition, actor, &input, context, runtime);
        if pair
            .as_ref()
            .is_err_and(|error| error.code == crate::problem::CALL_CONTEXT_INVALID_PROBLEM)
        {
            drop(crate::access::take_pending_call_context());
        }
        self.audited("admit", actor, None, None, async {
            let owner = self.owner(actor)?;
            let pair = pair?;
            let binding = binding.await?;
            self.admit_bound_status(
                definition,
                input,
                &owner,
                pair.as_ref(),
                key,
                binding.as_ref(),
                runtime,
                expected_revision,
                None,
            )
            .await
        })
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Event admission retains source, subscription, exact envelope and current downstream binding independently"
    )]
    pub(crate) async fn admit_event_owned(
        &self,
        definition: &Definition,
        event: Value,
        trigger: &crate::event_trigger::EventTrigger,
        actor: &Actor,
        key: &str,
        binding: &str,
        runtime: &crate::runtime::RuntimeConfig,
        event_binding: &str,
    ) -> Result<Uuid> {
        self.audited("event-admit", actor, None, None, async {
            self.admit_bound(
                definition,
                event,
                &self.owner(actor)?,
                None,
                key,
                binding,
                Some(runtime),
                &definition.digest,
                Some((event_binding, trigger)),
            )
            .await
        })
        .await
    }

    /// Only operators see the case reference and which office holds a run. Every
    /// other caller gets the same answer whether the workflow has one or not.
    pub(super) fn visible_to(actor: &Actor, mut status: RunStatus) -> RunStatus {
        status.case_reference = status.case_reference.filter(|_| actor.operator);
        status.office = status.office.filter(|_| actor.operator);
        status.office_label = status.office_label.filter(|_| actor.operator);
        status.follow_up_resolved_by = status.follow_up_resolved_by.filter(|_| actor.operator);
        status.follow_up_recorded_at = status.follow_up_recorded_at.filter(|_| actor.operator);
        status
    }

    pub async fn status_owned(&self, run: Uuid, actor: &Actor) -> Result<RunStatus> {
        self.audited("status", actor, Some(run), None, async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            let row = tx
                .query_one(
                    &format!("{} WHERE r.run_id=$1", self.status_select()),
                    &[&run],
                )
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            Ok(Self::visible_to(actor, self.status_from_row(&row)?))
        })
        .await
    }
    /// Read one owned run only when its flow remains in the caller's current
    /// action policy. The filter is part of the status query so a denied flow
    /// cannot materialize protected status before the refusal is returned.
    pub(crate) async fn status_owned_for_workflows(
        &self,
        run: Uuid,
        actor: &Actor,
        allowed_flows: &[String],
    ) -> Result<RunStatus> {
        let flows = Self::run_list_flows(allowed_flows)?;
        self.audited("status", actor, Some(run), None, async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let row = tx
                .query_opt(
                    &format!(
                        "{} WHERE r.run_id=$1 AND (r.owner_hash=$2 OR $3) AND r.workflow_id=ANY($4)",
                        self.status_select()
                    ),
                    &[&run, &self.owner(actor)?, &actor.operator, &flows],
                )
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            let row = row.ok_or_else(|| refused("run-absent", "run was not found"))?;
            Ok(Self::visible_to(actor, self.status_from_row(&row)?))
        })
        .await
    }
    /// Resolve only the accepted call behind the requester's current payment
    /// wait. Never trust a collection ID or a connection from the requester.
    pub(crate) async fn collection_checkout(
        &self,
        status: &RunStatus,
        actor: &Actor,
        bill: &registry_payment_client::RequestCollection,
        runtime: &RuntimeConfig,
        adapters: &dyn AdapterSet,
        trace: Option<&registry_platform_httpsec::TraceContext>,
    ) -> Result<registry_payment_client::CollectionCheckout> {
        let run = status.run_id;
        self.audited("collection-checkout", actor, Some(run), None, async {
            let hidden = || refused("run-absent", "checkout was not found");
            if actor.operator || status.state != "running" {
                return Err(hidden());
            }
            let definition = self.definition_owned(run, actor).await?;
            let Some(Step::WaitFor { wait_for, .. }) = definition.workflow.steps.get(&status.step)
            else {
                return Err(hidden());
            };
            let Some(Step::Call { call, .. }) = definition.workflow.steps.get(&wait_for.step)
            else {
                return Err(hidden());
            };
            if call.operation != crate::protocol::Operation::RequestCollection
                || !matches!(
                    definition.completion(wait_for)?.kind,
                    CompletionKind::PaymentCollection {}
                )
                || runtime.binding_digest_for(&definition.workflow)? != status.binding_digest
            {
                return Err(hidden());
            }
            let Some(ConnectionConfig::Payments(payment)) =
                runtime.connections.get(&call.connection)
            else {
                return Err(hidden());
            };
            let origin = payment.checkout_base_url.as_ref().ok_or_else(hidden)?;
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let row = tx
                .query_opt(
                    &format!(
                        "SELECT r.outputs FROM {0}.runs r
                 JOIN {0}.completion_waits w USING (run_id,step)
                 JOIN {0}.jobs j USING (run_id,step)
                 WHERE r.run_id=$1 AND r.step=$2 AND r.owner_hash=$3 AND r.binding_digest=$4
                   AND j.state IN ('pending','leased') AND w.timeout_at>transaction_timestamp()
                   AND r.deadline_at>transaction_timestamp() AND NOT r.cancel_requested
                   AND NOT r.authored_cancel_requested AND NOT r.restore_review_required
                   AND (SELECT NOT restore_hold FROM {0}.control WHERE id)",
                        self.namespace
                    ),
                    &[
                        &run,
                        &status.step,
                        &self.owner(actor)?,
                        &status.binding_digest,
                    ],
                )
                .await
                .map_err(unavailable)?
                .ok_or_else(hidden)?;
            let mut outputs: BTreeMap<String, Value> =
                self.open_value(run, "outputs", "", &row.get::<_, Value>(0))?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let accepted: registry_payment_client::CollectionAccepted =
                serde_json::from_value(outputs.remove(&wait_for.step).ok_or_else(hidden)?)
                    .map_err(|_| hidden())?;
            if accepted.validate().is_err()
                || !accepted.simulation
                || accepted.bill_id != bill.bill_id
                || accepted.bill_version != bill.bill_version
            {
                return Err(hidden());
            }
            adapters
                .collection_checkout(&call.connection, &accepted, origin, trace)
                .await
        })
        .await
    }

    pub async fn definition_owned(&self, run: Uuid, actor: &Actor) -> Result<Arc<Definition>> {
        self.audited("definition-read", actor, Some(run), None, async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            let row = tx
                .query_one(
                    &format!(
                        "SELECT snapshot,workflow_id FROM {}.runs WHERE run_id=$1",
                        self.namespace
                    ),
                    &[&run],
                )
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            let sealed: Option<Value> = row.get(0);
            let snapshot: RunSnapshot = self.open_value(
                run,
                "snapshot",
                "",
                sealed.as_ref().ok_or_else(|| {
                    refused(
                        "payload-erased",
                        "this terminal run retains only its spent-key tombstone",
                    )
                })?,
            )?;
            self.definition(&snapshot)
                .map_err(|finding| Definition::run_refused(&finding, run, row.get(1)))
        })
        .await
    }
    pub async fn list_owned(
        &self,
        limit: u32,
        actor: &Actor,
        allowed_flows: &[String],
    ) -> Result<Vec<RunStatus>> {
        Ok(self
            .list_owned_page(limit, None, RunListFilter::default(), actor, allowed_flows)
            .await?
            .runs)
    }
    pub async fn list_owned_page(
        &self,
        limit: u32,
        cursor: Option<&str>,
        filter: RunListFilter,
        actor: &Actor,
        allowed_flows: &[String],
    ) -> Result<RunListPage> {
        // The journal has every search for a reference, also a refused one, and
        // never the reference itself.
        let searched = filter.case_reference.as_ref().map(|value| {
            let reference = self.reference("case-reference-v1", value.as_str());
            ("caseReferenceRef", json!(reference))
        });
        let named = Named {
            before: searched.into_iter().collect(),
            ..Named::default()
        };
        self.audited_naming("list", actor, None, None, &named, async {
            if !(1..=100).contains(&limit) {
                return Err(refused(
                    "list-limit-invalid",
                    "choose a run list limit between 1 and 100",
                ));
            }
            filter.check()?;
            if filter.reads_operator_facts() {
                Self::operator(actor)?;
            }
            let flows = Self::run_list_flows(allowed_flows)?;
            let anchor = self.run_list_anchor(cursor, actor, &flows, &filter)?;
            let (query, found) = self.run_list_query(limit, &filter, actor, &flows, anchor)?;
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let rows = tx
                .query(&query, &found.values())
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            let mut runs = rows
                .iter()
                .map(|r| Ok(Self::visible_to(actor, self.status_from_row(r)?)))
                .collect::<Result<Vec<_>>>()?;
            let more = runs.len() > limit as usize;
            runs.truncate(limit as usize);
            let next_cursor = if more {
                Some(self.run_list_cursor(
                    runs.last().expect("a full nonempty page"),
                    actor,
                    &flows,
                    &filter,
                )?)
            } else {
                None
            };
            Ok(RunListPage { runs, next_cursor })
        })
        .await
    }
    pub async fn inspect_owned(
        &self,
        run: Uuid,
        binding: &str,
        actor: &Actor,
    ) -> Result<RunInspection> {
        self.audited("inspect", actor, Some(run), None, async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let mut inspection = self.inspect(run, binding).await?;
            inspection.run = Self::visible_to(actor, inspection.run);
            Ok(inspection)
        })
        .await
    }
    pub async fn inspect_runtime_owned(
        &self,
        run: Uuid,
        runtime: &crate::runtime::RuntimeConfig,
        actor: &Actor,
    ) -> Result<RunInspection> {
        self.audited("inspect", actor, Some(run), None, async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let mut inspection = self.inspect_runtime(run, runtime).await?;
            inspection.run = Self::visible_to(actor, inspection.run);
            Ok(inspection)
        })
        .await
    }

    pub async fn retry_same_owned(
        &self,
        run: Uuid,
        binding: &str,
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<()> {
        self.retry_same_owned_if(run, binding, actor, reason, None)
            .await
    }

    /// `retry_same_owned` for what a person inspected. A step that is no longer
    /// like that is refused and stays as it is.
    pub async fn retry_same_owned_if(
        &self,
        run: Uuid,
        binding: &str,
        actor: &Actor,
        reason: &CoordinatorReason,
        expected: Option<&ExpectedRetry>,
    ) -> Result<()> {
        validate_reason(reason, false)?;
        let named = expected
            .and_then(|expected| expected.code.as_deref())
            .and_then(super::sent::held_send)
            .map(|code| ("namedCode", json!(code)));
        let named = Named {
            before: named.into_iter().collect(),
            ..Named::default()
        };
        let work = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx, run, actor).await?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let mut owned = self.clone();
            owned.replay_actor = Some(actor.clone());
            owned.replay_reason = Some(reason.clone());
            owned.retry_same_if(run, binding, expected).await
        };
        self.audited_naming("retry-same", actor, Some(run), Some(reason), &named, work)
            .await
    }
    /// End a held step that its run has left, or that a stopped run still
    /// holds. The worker commits an uncertain mark before it sends anything, so
    /// a step without one had no effect.
    pub(super) async fn settle_unsent(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
    ) -> std::result::Result<(), DispatchError> {
        tx.execute(
            &format!(
                "UPDATE {}.jobs SET state='cancelled',updated_at=transaction_timestamp() WHERE run_id=$1 AND state='unknown' AND NOT uncertain",
                self.namespace
            ),
            &[&run],
        )
        .await?;
        Ok(())
    }
    /// End a held step whose run limit has passed: nothing else reaches it, so
    /// a cancel makes the handover that the limit makes for a running case.
    async fn expire_held(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        code: &str,
        snapshot: &Value,
    ) -> std::result::Result<Vec<StoppedRun>, DispatchError> {
        tx.execute(&format!("UPDATE {}.runs SET cancel_requested=true,state='expired',failure_code=$2,failure_path=NULL,completed_at=clock_timestamp(),state_since=transaction_timestamp() WHERE run_id=$1",self.namespace),&[&run,&code]).await?;
        self.settle_unsent(tx, run).await?;
        self.deadline_handover(tx, run, step, snapshot).await?;
        let untold = self.end_waits(tx, run, step, None).await?;
        self.note_state(tx, run).await?;
        Ok(untold)
    }
    /// Either the deferred cancel or the lost reply can come first. Once
    /// both are recorded, let a person settle this command before onCancel.
    /// A retry just requested by a person still has zero attempts.
    pub(super) async fn hold_cancelled_repeat(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
    ) -> std::result::Result<bool, DispatchError> {
        let held = tx
            .execute(
                &format!(
                    "UPDATE {0}.jobs j SET state='unknown',next_attempt_at=NULL,
                        attempt_started_at=NULL,updated_at=transaction_timestamp()
                 FROM {0}.runs r WHERE j.run_id=$1 AND j.step=$2 AND j.state='pending'
                   AND j.uncertain AND j.attempt>0 AND r.run_id=j.run_id
                   AND r.authored_cancel_pending_step=j.step",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        Ok(held == 1)
    }

    /// Stop further progression. An in-flight effect remains uncertain until an
    /// authoritative receipt is observed. Cancellation never undoes a product effect.
    pub async fn cancel_owned(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<RunStatus> {
        self.cancel_owned_if(run, actor, reason, None).await
    }
    /// `cancel_owned` for what a person inspected. A live run that is no longer
    /// like that is refused and stays as it is.
    pub async fn cancel_owned_if(
        &self,
        run: Uuid,
        actor: &Actor,
        reason: &CoordinatorReason,
        expected: Option<&ExpectedCancel>,
    ) -> Result<RunStatus> {
        validate_reason(reason, false)?;
        self.audited("cancel",actor,Some(run), Some(reason),async {
            let mut client=self.client().await.map_err(unavailable)?;
            let tx=client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx,run,actor).await?;
            // Match Dispatch's job-then-run lock order. The product stop flag
            // fences every subsequent I/O check and next-step enqueue.
            let row = tx
                .query_one(
                    &format!(
                        "SELECT j.step,
                                j.state,
                                j.uncertain,
                                r.state,
                                r.restore_review_required,
                                r.snapshot,
                                r.authored_cancel_requested,
                                EXISTS(
                                    SELECT 1
                                    FROM {0}.completion_waits w
                                    WHERE w.run_id=j.run_id AND w.step=j.step
                                ),
                                r.workflow_id,
                                r.cancel_requested,r.outputs,
                                EXISTS(SELECT 1 FROM {0}.run_work w WHERE w.run_id=j.run_id AND w.visit=0),
                                j.failure_code,
                                j.generation,
                                r.hold_code IS NOT NULL
                         FROM {0}.jobs j
                         JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step
                         WHERE j.run_id=$1
                         FOR UPDATE OF j, r",
                        self.namespace
                    ),
                    &[&run],
                )
                .await
                .map_err(unavailable)?;
            let step:String=row.get(0);let state:String=row.get(1);
            let uncertain:bool=row.get(2);
            let run_state:String=row.get(3);
            let cancel_requested:bool=row.get(9);
            let settled_failure=run_state=="failed" && (state=="delivered" || row.get::<_,bool>(11)) && !uncertain && !row.get::<_,bool>(4);
            // An expired run can retain a recoverable office handover. A
            // cancellation must never replace its terminal state or reason.
            let live=!settled_failure && !matches!(run_state.as_str(),"finished"|"cancelled"|"cancelled-after-effect"|"expired");
            if !live {
                // A run can have ended by a cancel with its step still held: up
                // to v0.62.0 a lapse did not see a cancel that committed while
                // it was decided. A repeated cancel settles such a step.
                if !row.get::<_,bool>(4) {
                    self.settle_unsent(&tx,run).await.map_err(unavailable)?;
                }
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.status(run).await;
            }
            let changed=||refused("cancel-refused","inspect the current step, its generation and whether the run is held before cancelling");
            if expected.is_some_and(|e|e.step!=step || e.generation!=row.get::<_,i64>(13) || e.held!=row.get::<_,bool>(14)) {
                return Err(changed());
            }
            let waiting=row.get::<_,bool>(7);
            // A cancel is the way out for a live run whose retained definition
            // this version refuses. It ends the run from what is stored, so
            // the refused definition's own cancel route never runs.
            let snapshot:Option<Value>=row.get(5);
            let definition=match snapshot.as_ref() {
                Some(sealed) => {
                    let snapshot=self.open_value::<RunSnapshot>(run,"snapshot","",sealed).map_err(unavailable)?;
                    match self.definition(&snapshot) {
                        Ok(definition) => Some(definition),
                        // Another release admitted this run and none held it yet.
                        Err(_) if expected.is_some_and(|e|!e.held) => return Err(changed()),
                        Err(_) => {
                            let ended=self.cancel_unreadable(&tx,run,&step,actor,reason).await?;
                            tx.commit().await.map_err(unavailable)?;
                            drop(client);
                            if let Some((outcome,untold))=ended {
                                self.metrics.record_run_finished(outcome);
                                for line in &untold { self.stops.write(line); }
                            }
                            return self.status(run).await;
                        }
                    }
                }
                None if waiting => return Err(unavailable("active wait has no snapshot")),
                _ => None,
            };
            let overdue_hold=!matches!(state.as_str(),"pending"|"leased") && !row.get::<_,bool>(4)
                && tx.query_one(&format!("SELECT deadline_at<=clock_timestamp() FROM {}.runs WHERE run_id=$1",self.namespace),&[&run]).await.map_err(unavailable)?.get::<_,bool>(0);
            // Whatever held a withdrawal, and whichever route led to it, this
            // run will not learn more. Its code then says that the request may
            // still be open, so the call no longer has to. A result that
            // Casework no longer keeps proves that the request has ended.
            let asked=||self.note_action(&tx,run,&step,"cancel",Some(actor),Some(reason));
            if let Some(sealed)=snapshot.as_ref().filter(|_|overdue_hold && definition.as_deref().is_some_and(|definition|definition.workflow.withdraws(&step).is_some())) {
                let code=if row.get::<_,Option<&str>>(12)==Some(RESULT_EXPIRED) {
                    tx.execute(&format!("UPDATE {}.jobs SET uncertain=false WHERE run_id=$1 AND step=$2",self.namespace),&[&run,&step]).await.map_err(unavailable)?;
                    "deadline-reached"
                } else {
                    tx.execute(&format!("UPDATE {}.jobs SET uncertain=false,failure_code=$3,failure_path=NULL,hold_detail=NULL WHERE run_id=$1 AND step=$2",self.namespace),&[&run,&step,&WITHDRAWAL_UNCONFIRMED]).await.map_err(unavailable)?;
                    WITHDRAWAL_UNCONFIRMED
                };
                asked().await.map_err(unavailable)?;
                let untold=self.expire_held(&tx,run,&step,code,sealed).await.map_err(unavailable)?;
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                for line in &untold { self.stops.write(line); }
                self.metrics.record_run_finished(RunOutcome::Expired);
                return self.status(run).await;
            }
            if row.get::<_,bool>(6) {
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.status(run).await;
            }
            let authored=definition.as_ref().filter(|_|waiting);
            if let Some(definition)=authored.filter(|definition|matches!(definition.workflow.steps.get(&step),Some(Step::WaitFor{on_cancel:Some(_),..}))) {
                asked().await.map_err(unavailable)?;
                if state=="leased" {
                    tx.execute(&format!("UPDATE {}.runs SET authored_cancel_requested=true,authored_cancel_pending_step=$2 WHERE run_id=$1 AND step=$2",self.namespace),&[&run,&step]).await.map_err(unavailable)?;
                } else {
                    self.route_authored_cancel(&tx,run,&step,definition,true).await.map_err(unavailable)?;
                }
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.status(run).await;
            }
            // A cancel that arrives after dispatch intent is recorded for a call
            // directly preceding its cancellable wait defers to that wait's
            // onCancel route if the call is accepted, without stopping recovery
            // while the effect remains uncertain.
            if uncertain
                && !cancel_requested
                && definition
                    .as_deref()
                    .and_then(|definition| Self::adjacent_cancellable_wait(definition, &step))
                    .is_some()
            {
                asked().await.map_err(unavailable)?;
                tx.execute(
                    &format!(
                        "UPDATE {}.runs
                         SET authored_cancel_requested=true,
                             authored_cancel_pending_step=$2
                         WHERE run_id=$1 AND step=$2",
                        self.namespace
                    ),
                    &[&run, &step],
                )
                .await
                .map_err(unavailable)?;
                let product = definition.as_deref().is_some_and(|definition| {
                    matches!(definition.workflow.steps.get(&step), Some(Step::Call { call, .. })
                        if call.operation.repeat_window(None) == Some(RepeatWindow::Product))
                });
                let stopped = if state=="pending" && product
                    && self.hold_cancelled_repeat(&tx,run,&step).await.map_err(unavailable)? {
                    tx.execute(&format!("UPDATE {}.runs SET state='attention',state_since=transaction_timestamp() WHERE run_id=$1",self.namespace),&[&run]).await.map_err(unavailable)?;
                    let cause = row.get::<_,Option<&str>>(12).unwrap_or("remote-uncertain");
                    self.note_lost(&tx,run,&step,cause).await.map_err(unavailable)?;
                    self.note_state(&tx,run).await.map_err(unavailable)?;
                    self.stopped_run(&tx,run,"attention").await.map_err(unavailable)?
                } else { None };
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                if let Some(line)=stopped { self.stops.write(&line); }
                return self.status(run).await;
            }
            // Stopping observation does not withdraw a review. Without a route
            // that does, a cancel would drop the work the workflow assigns to
            // an office at the run deadline.
            if let Some(definition)=definition.as_deref() {
                let StoredOutputs {outputs,review_ids,..}=self.open_value(run,"outputs","",&row.get::<_,Value>(10)).map_err(unavailable)?;
                let in_flight=(uncertain||state=="leased").then_some(step.as_str());
                if definition.workflow.cancel_leaves_review_open(in_flight,&outputs,&review_ids) {
                    let Some(sealed)=snapshot.as_ref().filter(|_|overdue_hold) else {
                        return Err(refused("cancel-refused","a review may still be open and no onCancel route withdraws it"));
                    };
                    asked().await.map_err(unavailable)?;
                    let untold=self.expire_held(&tx,run,&step,"deadline-reached",sealed).await.map_err(unavailable)?;
                    tx.commit().await.map_err(unavailable)?;
                    drop(client);
                    for line in &untold { self.stops.write(line); }
                    self.metrics.record_run_finished(RunOutcome::Expired);
                    return self.status(run).await;
                }
            }
            let mut cancelled=None;
            let next=if uncertain||state=="leased"||row.get::<_,bool>(4) {
                "attention"
            } else if state=="pending" {
                "cancel-requested"
            } else {
                let outcome=match definition.as_deref() {
                    Some(definition)=>self.cancellation_outcome(&tx,run,definition).await.map_err(unavailable)?,
                    None=>RunOutcome::Cancelled,
                };
                cancelled=Some(outcome);
                outcome.as_str()
            };
            // Another cancel that changes nothing is not an entry of its own.
            if !cancel_requested || run_state!=next {
                asked().await.map_err(unavailable)?;
            }
            // The step is still running, or nobody knows how it ended. A cancel
            // of a run that is in attention already is not another stop.
            let stops=next=="attention" && run_state!="attention" && !row.get::<_,bool>(4);
            tx.execute(&format!("UPDATE {}.runs SET cancel_requested=true,state=$2,completed_at=CASE WHEN $2 IN ('cancelled','cancelled-after-effect') THEN transaction_timestamp() ELSE completed_at END,state_since=CASE WHEN $2='attention' AND (state='attention' OR restore_review_required) THEN state_since WHEN $2<>'cancel-requested' THEN transaction_timestamp() END WHERE run_id=$1",self.namespace),&[&run,&next]).await.map_err(unavailable)?;
            if cancelled.is_some() {
                self.settle_unsent(&tx,run).await.map_err(unavailable)?;
            }
            if let Some(sealed)=snapshot.as_ref().filter(|_|cancelled.is_some()) {
                self.deadline_handover(&tx,run,&step,sealed).await.map_err(unavailable)?;
            }
            let untold=self.end_waits(&tx,run,&step,None).await.map_err(unavailable)?;
            if cancelled.is_some() {
                self.note_state(&tx,run).await.map_err(unavailable)?;
            } else if stops {
                let entry=history::Entry{result:Some(next),cause:Some("cancel-requested"),..history::Entry::at(history::kind::STOPPED,&step)};
                self.note(&tx,run,entry).await.map_err(unavailable)?;
            }
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            for line in &untold { self.stops.write(line); }
            // A pending step is cancelled by Dispatch below, which counts it
            // and records its handover.
            if let Some(outcome)=cancelled { self.metrics.record_run_finished(outcome); }
            // A run that was in attention before has its line already.
            if stops {
                self.stops.write(&StoppedRun{run,workflow:row.get(8),step:step.clone(),state:next,code:"cancel-requested".to_owned()});
            }
            if state=="pending" && !row.get::<_,bool>(4) { let _outcome=self.dispatcher()?.cancel(&JobKey::new(run,step).map_err(unavailable)?).await.map_err(unavailable)?; }
            self.status(run).await
        }).await.map(|status| Self::visible_to(actor, status))
    }
    pub async fn reconcile_owned(
        &self,
        run: Uuid,
        binding: &str,
        actor: &Actor,
        reason: &CoordinatorReason,
        adapters: &dyn AdapterSet,
    ) -> Result<RunInspection> {
        validate_reason(reason, false)?;
        self.audited("reconcile",actor,Some(run), Some(reason),async {
            let mut client=self.client().await.map_err(unavailable)?;
            let tx=client.transaction().await.map_err(unavailable)?;
            self.authorize_run(&tx,run,actor).await?;
            let row=tx.query_one(&format!("SELECT r.step,r.snapshot,j.command,j.generation,j.state,r.outputs,r.binding_digest,j.lease_expires_at>clock_timestamp(),r.workflow_id,j.uncertain AND r.state IN ({ENDED_STATES}) FROM {}.runs r JOIN {}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id=$1",self.namespace,self.namespace),&[&run]).await.map_err(unavailable)?;
            let step:String=row.get(0);let generation:i64=row.get(3);
            if row.get::<_,String>(6)!=binding || row.get::<_,String>(4)=="leased" && row.get::<_,Option<bool>>(7).unwrap_or(true){return Err(refused("reconcile-refused","preserve the original binding and wait for the active lease to settle"));}
            // A run whose retained definition does not restore is refused with
            // that reason before anything about its command is considered.
            let snapshot:Option<RunSnapshot>=row.get::<_,Option<Value>>(1).map(|sealed|self.open_value(run,"snapshot","",&sealed)).transpose()?;
            let definition=snapshot.as_deref().map(|snapshot|self.definition(snapshot).map_err(|finding|Definition::run_refused(&finding,run,row.get(8)))).transpose()?;
            // A run that ended with a doubt, while its definition could not be
            // read, stays ended. Only a late decision goes on below, because its
            // receipt also closes the work of another run.
            let ended:bool=row.get(9);
            if ended && !matches!(snapshot,Some(RunSnapshot::Continuation{..})) {
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                return self.check_ended_receipt(run,actor,reason,adapters,refused("reconcile-raced","run progress changed; inspect its current state")).await;
            }
            let sealed:Option<Value>=row.get(2);
            let command:FrozenCommand=self.open_value(run,"command",&step,sealed.as_ref().ok_or_else(||refused("reconcile-refused","the run has no prepared product command"))?)?;
            if command.request().operation.is_read(){return Err(refused("reconcile-refused","use same-command retry for a read operation"));}
            // A linked disposition separately pins a conditional service action.
            // Older, general Action snapshots retain their original contract.
            let reviewed=snapshot.as_ref().is_some_and(|s|s.receipt_only(command.request().operation));
            if !reviewed && !command.request().operation.supports_read_receipt(){return Err(refused("reconciliation-unavailable","this operation has no authoritative original-result lookup; where inspection allows retry-same, only that can settle an uncertain result, and a cancel takes it away"));}
            let (Some(snapshot),Some(definition))=(snapshot,definition) else{return Err(refused("payload-erased","only the spent-key tombstone is retained"));};
            let Some(Step::Call{call,next,..})=definition.workflow.steps.get(&step) else{return Err(refused("definition-invalid","pinned step is not a product call"));};
            if !command.matches_call(&definition,call){return Err(refused("reconcile-refused","the original command does not match its pinned operation; preserve the held run for investigation"));}
            let contract=definition.operation_contract(call)?;
            let StoredOutputs {outputs,review_ids,review_history}=self.open_value(run,"outputs","",&row.get::<_,Value>(5))?;
            tx.commit().await.map_err(unavailable)?;
            drop(client);
            let observation=tokio::time::timeout(Duration::from_secs(10),async {
                if reviewed {
                    match command.preparation() {
                        Some(bytes)=>adapters.reviewed_action_receipt(command.request(),bytes).await,
                        None=>ReconciliationOutcome::Unresolved{code:"invalid-command".into()}
                    }
                } else {
                    adapters.reconcile(command.request(),outputs.get(&step)).await
                }
            }).await;
            let check=observation.as_ref().map_or(ReceiptCheck::UNANSWERED,ReconciliationOutcome::receipt_check);
            if let Ok(ReconciliationOutcome::Confirmed(value))=observation {
                // Recovery settles the same pinned Operation as normal dispatch.
                // Invalid evidence cannot clear uncertainty or release downstream work.
                contract.check_output(&value).map_err(|_|refused("reconcile-refused","the original receipt does not match the pinned operation output; keep the run held and verify the owning product receipt"))?;
                if let RunSnapshot::Continuation{authority,..}=&snapshot {
                    if !outputs.get(&definition.workflow.start).is_some_and(|record|authority.matches_receipt(&definition.workflow,call,record,&value)) {
                        return Err(refused("reconcile-refused","Check the receipt for the original reviewed record. The office handover stays open."));
                    }
                }
                let mut client=self.client().await.map_err(unavailable)?;
                let tx=client.transaction().await.map_err(unavailable)?;
                self.authorize_run(&tx,run,actor).await?;
                // An expired lease may still be persisted in recovery-only mode.
                // Recheck its expiry under the job/run locks so a renewed lease
                // cannot race receipt observation and settle active work.
                let current = tx
                    .query_one(
                        &format!(
                            "SELECT j.generation,
                                    j.state,
                                    r.step,
                                    j.command,
                                    r.cancel_requested,
                                    j.lease_expires_at>clock_timestamp(),
                                    r.authored_cancel_pending_step
                             FROM {0}.jobs j
                             JOIN {0}.runs r ON r.run_id=j.run_id
                             WHERE j.run_id=$1 AND j.step=$2
                             FOR UPDATE OF j, r",
                            self.namespace
                        ),
                        &[&run, &step],
                    )
                    .await
                    .map_err(unavailable)?;
                if current.get::<_,i64>(0)!=generation || current.get::<_,String>(2)!=step || current.get::<_,Option<Value>>(3)!=sealed || current.get::<_,String>(1)=="leased" && current.get::<_,Option<bool>>(5).unwrap_or(true) {
                    return Err(refused("reconcile-raced","run progress changed; inspect its current state"));
                }
                let input_row=tx.query_one(&format!("SELECT input FROM {}.runs WHERE run_id=$1",self.namespace),&[&run]).await.map_err(unavailable)?;
                let input:Value=self.open_value(run,"input","",&input_row.get::<_,Value>(0))?;
                let payload=Payload{snapshot,input,outputs,review_ids,review_history,command:Some(command)};
                let detail=Detail{next:Some(next.clone()),output:Some(value),outcome:None,failure_code:None,failure_path:None,routed_failure:false,service_deadline_routed:false,uncertain:false,recovery_hold:false,observation_pause_seconds:None,opening_interval:None,receipt_expired:false,completed_without_effect:false,draft_accepted:false,marked_not_sent:None,revision_read:None,recheck_seconds:None,follow:None,hold_detail:None,result_of:None};
                let cancel = StepCancelIntent::for_step(
                    ended || current.get(4),
                    current.get::<_, Option<String>>(6).as_deref(),
                    &step,
                );
                self.note_receipt_check(&tx,run,&step,None,check.result,reason).await.map_err(unavailable)?;
                let written=self.apply_success(&tx,run,&step,payload,&detail,cancel).await.map_err(unavailable)?;
                let mapping_failed=written=="failed";
                tx.execute(&format!("UPDATE {}.jobs SET state='delivered',attempt=GREATEST(attempt,1),uncertain=false,next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=transaction_timestamp(),dead_lettered_at=NULL,expired_at=NULL,failure_code=NULL,failure_path=NULL,hold_detail=NULL WHERE run_id=$1 AND step=$2",self.namespace),&[&run,&step]).await.map_err(unavailable)?;
                if mapping_failed || Self::no_external_calls_after(&definition,next) {
                    self.lift_restore_review(&tx,run).await.map_err(unavailable)?;
                }
                if written!="running" {
                    self.note_state(&tx,run).await.map_err(unavailable)?;
                }
                let stopped=self.stopped_run(&tx,run,written).await.map_err(unavailable)?;
                tx.commit().await.map_err(unavailable)?;
                drop(client);
                if let Some(outcome)=RunOutcome::from_state(written) { self.metrics.record_run_finished(outcome); }
                if let Some(stopped)=&stopped { self.stops.write(stopped); }
            } else {
                self.keep_receipt_check(run,&step,None,check.result,reason).await?;
            }
            // Missing, expired or unavailable receipts never prove no effect.
            let mut inspection=self.inspect(run,binding).await?;
            inspection.run=Self::visible_to(actor,inspection.run);
            inspection.receipt_check=Some(check);
            Ok(inspection)
        }).await
    }
    // Failed dead letters remain recoverable. A delivered current step or a
    // recorded handover identifies the settled workflow failure that has no
    // command left to retry.
    fn settled_failure_predicate(&self) -> String {
        format!("(EXISTS(SELECT 1 FROM {0}.jobs current_job WHERE current_job.run_id=r.run_id AND current_job.step=r.step AND current_job.state='delivered') OR EXISTS(SELECT 1 FROM {0}.run_work ended WHERE ended.run_id=r.run_id AND ended.visit=0))", self.namespace)
    }

    /// A doubt that nobody has closed. One that a person closed after a look at
    /// the receiver stays in the row, and holds nothing back.
    pub(super) fn open_doubt() -> String {
        format!("(j.uncertain AND j.failure_code IS DISTINCT FROM '{RECEIVER_CHECKED}')")
    }

    pub(super) fn settled_jobs_predicate(&self) -> String {
        format!("(r.state IN ('finished','cancelled','cancelled-after-effect','expired') OR (r.state='failed' AND {1})) AND NOT EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND ({2} OR j.state IN ('pending','leased','unknown')))", self.namespace, self.settled_failure_predicate(), Self::open_doubt())
    }

    pub(super) fn terminal_retention_predicate(&self) -> String {
        format!("{} AND NOT EXISTS(SELECT 1 FROM {}.run_work w WHERE w.run_id=r.run_id AND w.state IN ('unknown','open'))", self.settled_jobs_predicate(), self.namespace)
    }

    // Boolean-equivalent negation of `terminal_retention_predicate` OR
    // `r.restore_review_required`, ordered so active (`running`, `attention`)
    // and restore-review runs short-circuit without touching `{ns}.jobs`, while
    // keeping recoverable `failed` runs and runs with active/uncertain jobs in
    // scope.
    pub(super) fn live_runs_predicate(&self) -> String {
        format!("r.restore_review_required OR r.state NOT IN ('finished','cancelled','cancelled-after-effect','expired','failed') OR (r.state='failed' AND NOT {1}) OR EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND ({2} OR j.state IN ('pending','leased','unknown'))) OR EXISTS(SELECT 1 FROM {0}.run_work w WHERE w.run_id=r.run_id AND w.state IN ('unknown','open'))", self.namespace, self.settled_failure_predicate(), Self::open_doubt())
    }

    /// Serialize service startup checks with activation and admission, then
    /// hold each retained run whose definition this version refuses.
    pub(crate) async fn check_runtime_bindings(
        &self,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.lock_admissions(&tx).await?;
        let refused = self.scan_live_definitions(&tx, Some(runtime), true).await?;
        let refused_runs: Vec<Uuid> = refused.iter().map(|run| run.run_id).collect();
        // The scan read every live run, so a held one that it does not name can
        // be read again.
        let readable: Vec<Uuid> = tx
            .query(
                &format!(
                    "SELECT r.run_id FROM {}.runs r WHERE r.hold_code='{DEFINITION_REFUSED}' AND r.state NOT IN ({ENDED_STATES})
                       AND r.payload_erased_at IS NULL AND r.run_id<>ALL($1) AND ({}) ORDER BY r.run_id",
                    self.namespace,
                    self.live_runs_predicate()
                ),
                &[&refused_runs],
            )
            .await
            .map_err(unavailable)?
            .iter()
            .map(|row| row.get(0))
            .collect();
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        for run in &refused {
            self.hold_definition_refused(run.run_id, &run.finding_code)
                .await?;
        }
        for run in readable {
            self.lift_definition_hold(run).await?;
        }
        Ok(())
    }

    /// The same check for `/ready`, which lifts no hold, run in a `REPEATABLE READ READ ONLY`
    /// transaction without acquiring `admission_lock` so periodic readiness
    /// probes never stall or cause `503` failures on overlapping workflow
    /// admissions. Admissions still re-check live bindings under their own
    /// exclusive lock.
    pub(crate) async fn check_runtime_bindings_for_readiness(
        &self,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        let refused = self
            .scan_live_definitions(&tx, Some(runtime), false)
            .await?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        for run in &refused {
            self.hold_definition_refused(run.run_id, &run.finding_code)
                .await?;
        }
        Ok(())
    }

    /// The same check for an operator's status report, and for a plan that
    /// changes a workflow. Neither holds anything. It runs in a
    /// `REPEATABLE READ READ ONLY` transaction without taking
    /// `admission_lock`, so status checks neither stall behind nor block
    /// workflow admissions. Returns every live run whose retained definition
    /// this version refuses, held or not.
    pub(crate) async fn observe_runtime_bindings(
        &self,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<Vec<HeldRun>> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        let refused = self.scan_live_definitions(&tx, Some(runtime), true).await?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(refused)
    }

    /// The same observation for a plan without changes, which a controller may
    /// call on every reconcile. It waits at most `ADMISSION_LOCK_TIMEOUT` for
    /// the admission lock and fails when another transaction holds it longer,
    /// so the plan answers that it could not verify the deployment instead of
    /// queueing behind an admission or an activation.
    pub(crate) async fn observe_runtime_bindings_for_plan(
        &self,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<Vec<HeldRun>> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        tx.batch_execute(&format!(
            "SET LOCAL lock_timeout = '{ADMISSION_LOCK_TIMEOUT}'"
        ))
        .await
        .map_err(unavailable)?;
        self.lock_admissions(&tx).await?;
        let refused = self.scan_live_definitions(&tx, Some(runtime), true).await?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(refused)
    }

    /// Validate each retained live definition against its own logical bindings.
    /// Called after activation audit intent, while the activation transaction
    /// holds `admission_lock` so new runs cannot invalidate the observation.
    /// Runs the full per-row live definition scan so `deployment::apply`
    /// retains complete snapshot decryption and custody verification.
    pub(crate) async fn check_live_bindings(
        &self,
        tx: &Transaction<'_>,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<()> {
        self.lock_admissions(tx).await?;
        self.scan_live_definitions(tx, Some(runtime), false).await?;
        Ok(())
    }

    /// Validate live bindings across distinct `(definition_digest,
    /// binding_digest)` pairs on hot-path admission under
    /// `admission_lock FOR UPDATE`, avoiding per-run snapshot transfer and
    /// AEAD decryption when the definition is already known or cached in
    /// `self.definitions`. Falls back to opening a row for the exact
    /// `(definition_digest, binding_digest)` pair whenever a cached definition
    /// does not match (for example, two snapshots sharing `definition.digest`
    /// with different unused `workflow.connections`).
    pub(super) async fn check_live_bindings_with_known(
        &self,
        tx: &Transaction<'_>,
        runtime: &crate::runtime::RuntimeConfig,
        known: Option<&Definition>,
    ) -> Result<()> {
        self.lock_admissions(tx).await?;
        let pairs = tx
            .query(
                &format!(
                    "SELECT DISTINCT r.definition_digest,r.binding_digest FROM {}.runs r WHERE r.payload_erased_at IS NULL AND NOT {} AND ({})",
                    self.namespace,
                    Self::held("r."),
                    self.live_runs_predicate()
                ),
                &[],
            )
            .await
            .map_err(unavailable)?;
        type BindingDigestCache = HashMap<
            (String, std::collections::BTreeMap<String, String>),
            std::result::Result<String, ()>,
        >;
        let mut expected_by_connections = BindingDigestCache::new();
        for row in &pairs {
            let definition_digest: String = row.get(0);
            let binding_digest: String = row.get(1);
            let fast_match = |definition: &Definition, cache: &mut BindingDigestCache| -> bool {
                let key = (
                    definition.digest.clone(),
                    definition.workflow.connections.clone(),
                );
                let expected = cache.entry(key).or_insert_with(|| {
                    runtime
                        .binding_digest_for(&definition.workflow)
                        .map_err(|_| ())
                });
                expected
                    .as_deref()
                    .is_ok_and(|digest| digest == binding_digest)
            };
            if let Some(definition) =
                known.filter(|definition| definition.digest == definition_digest)
            {
                if fast_match(definition, &mut expected_by_connections) {
                    continue;
                }
            }
            if let Some(definition) = self.definitions.get_by_digest(&definition_digest) {
                if fast_match(&definition, &mut expected_by_connections) {
                    continue;
                }
            }
            let Some(definition) = self
                .resolve_live_definition_for_digest(tx, &definition_digest, &binding_digest)
                .await?
            else {
                continue;
            };
            if !fast_match(&definition, &mut expected_by_connections) {
                return Err(refused("live-binding-conflict", LIVE_BINDING_ADVICE));
            }
        }
        Ok(())
    }

    async fn resolve_live_definition_for_digest(
        &self,
        tx: &Transaction<'_>,
        definition_digest: &str,
        binding_digest: &str,
    ) -> Result<Option<Arc<Definition>>> {
        let mut after = Uuid::nil();
        loop {
            let rows = tx
                .query(
                    &format!(
                        "SELECT r.run_id,r.snapshot FROM {}.runs r WHERE r.definition_digest=$1 AND r.binding_digest=$2 AND r.run_id>$3 AND r.payload_erased_at IS NULL AND NOT {} AND ({}) ORDER BY r.run_id LIMIT 10",
                        self.namespace,
                        Self::held("r."),
                        self.live_runs_predicate()
                    ),
                    &[&definition_digest, &binding_digest, &after],
                )
                .await
                .map_err(unavailable)?;
            if rows.is_empty() {
                return Ok(None);
            }
            for row in &rows {
                let id: Uuid = row.get(0);
                after = id;
                let snapshot: RunSnapshot =
                    self.open_value(id, "snapshot", "", &row.get::<_, Value>(1))?;
                if let Ok(definition) = self.definition(&snapshot) {
                    if definition.digest != definition_digest {
                        return Err(refused("live-binding-conflict", LIVE_BINDING_ADVICE));
                    }
                    return Ok(Some(definition));
                }
            }
        }
    }

    async fn lock_admissions(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.query_one(
            &format!(
                "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
                self.namespace
            ),
            &[],
        )
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// Restore each retained live definition and, given a runtime, check the
    /// restored ones against their original bindings. Return the runs whose
    /// definition this version refuses. Compiling a definition does no I/O,
    /// so a refusal is definite; a snapshot that cannot be read or opened, or
    /// a store that cannot answer, fails the whole scan instead. Runs whose
    /// original bindings no longer match refuse together, after the whole scan.
    async fn scan_live_definitions(
        &self,
        tx: &Transaction<'_>,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        include_held: bool,
    ) -> Result<Vec<HeldRun>> {
        let mut found = Vec::new();
        let mut conflicts = BindingConflicts::default();
        let mut expected_by_definition: HashMap<
            (String, std::collections::BTreeMap<String, String>),
            std::result::Result<String, ()>,
        > = HashMap::new();
        let mut after = Uuid::nil();
        let live = self.live_runs_predicate();
        loop {
            let rows=tx.query(&format!("SELECT r.run_id,r.snapshot,r.binding_digest,r.workflow_id,r.definition_digest FROM {}.runs r WHERE r.run_id>$1 AND r.payload_erased_at IS NULL AND ($2 OR NOT {}) AND ({live}) ORDER BY r.run_id LIMIT 100",self.namespace,Self::held("r.")),&[&after,&include_held]).await.map_err(unavailable)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let id: Uuid = row.get(0);
                after = id;
                let snapshot: RunSnapshot =
                    self.open_value(id, "snapshot", "", &row.get::<_, Value>(1))?;
                let definition = match self.definition(&snapshot) {
                    Ok(definition) => definition,
                    Err(finding) => {
                        found.push(HeldRun::new(id, row.get(3), row.get(4), &finding));
                        continue;
                    }
                };
                let Some(runtime) = runtime else { continue };
                if let Some((_, entry)) = runtime.deployment.as_ref().and_then(|deployment| {
                    deployment
                        .workflows
                        .iter()
                        .find(|(id, _)| id.as_str() == definition.workflow.id)
                }) {
                    crate::deployment::check_work_access(&definition, entry)?;
                }
                let expected = expected_by_definition
                    .entry((
                        definition.digest.clone(),
                        definition.workflow.connections.clone(),
                    ))
                    .or_insert_with(|| {
                        runtime
                            .binding_digest_for(&definition.workflow)
                            .map_err(|_| ())
                    });
                let original: String = row.get(2);
                if expected.as_deref() != Ok(original.as_str()) {
                    conflicts.add(id, &definition.workflow);
                }
            }
        }
        conflicts.refuse_any()?;
        Ok(found)
    }

    /// Hold one run whose retained definition this version refuses. The
    /// audit request is durable before the hold commits. A run already held,
    /// erased or settled is left as it is and audited no further. The hold
    /// has columns of its own: the state, the failure, the jobs, uncertainty,
    /// prepared commands, spent keys and restore-review mark of the run are
    /// kept, so that the run goes on from there when the hold is lifted.
    pub(crate) async fn hold_definition_refused(&self, run: Uuid, finding: &str) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        // A closed run may retain a handover or unknown reminder. Doctor
        // reports it and recovery rechecks its definition. It has no pending
        // dispatch to hold, so preserve its original terminal status and code.
        // A failure that nobody can recover is closed too.
        let Some(row) = tx.query_opt(&format!("SELECT r.step,r.workflow_id FROM {}.runs r WHERE r.run_id=$1 AND r.payload_erased_at IS NULL AND r.hold_code IS NULL AND r.state NOT IN ({ENDED_STATES}) AND NOT ({}) FOR UPDATE OF r",self.namespace,self.settled_jobs_predicate()),&[&run]).await.map_err(unavailable)? else {
            return Ok(());
        };
        let step: String = row.get(0);
        let request = self
            .security
            .audit
            .begin(
                AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                json!({"action":DEFINITION_REFUSED,"runRef":self.reference("run-v1",&run.to_string()),"stepRef":self.reference("step-v1",&step),"findingCode":finding}),
                json!({"action":DEFINITION_REFUSED,"outcome":"unknown"}),
            )
            .await
            .map_err(|_| refused("audit-unavailable", "durable audit is unavailable"))?;
        let held = async {
            tx.execute(&format!("UPDATE {}.runs SET hold_code='{DEFINITION_REFUSED}',held_at=transaction_timestamp() WHERE run_id=$1",self.namespace),&[&run]).await.map_err(unavailable)?;
            let entry = history::Entry {
                cause: Some(DEFINITION_REFUSED),
                ..history::Entry::at(history::kind::HELD, &step)
            };
            self.note(&tx, run, entry).await.map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)
        }
        .await;
        if held.is_ok() {
            self.stops.write(&StoppedRun {
                run,
                workflow: row.get(1),
                step,
                state: "attention",
                code: DEFINITION_REFUSED.to_owned(),
            });
        }
        request.finish(json!({"action":DEFINITION_REFUSED,"outcome":if held.is_ok(){"held"}else{"unknown"}})).await.map_err(|_|refused("audit-response-unavailable","the hold may have committed; check deployment status before continuing"))?;
        held
    }

    /// Let a run go on whose retained definition this version reads again. It
    /// continues from the state that it had below the hold.
    async fn lift_definition_hold(&self, run: Uuid) -> Result<()> {
        let request = self
            .security
            .audit
            .begin(
                AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                json!({"action":DEFINITION_HOLD_LIFTED,"runRef":self.reference("run-v1",&run.to_string())}),
                json!({"action":DEFINITION_HOLD_LIFTED,"outcome":"unknown"}),
            )
            .await
            .map_err(|_| refused("audit-unavailable", "durable audit is unavailable"))?;
        let lifted = async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let update = format!(
                "UPDATE {}.runs r SET hold_code=NULL,held_at=NULL WHERE r.run_id=$1 AND r.hold_code='{DEFINITION_REFUSED}'",
                self.namespace
            );
            let changed = self
                .note_changed(
                    &tx,
                    &update,
                    &[&run],
                    history::kind::HOLD_LIFTED,
                    DEFINITION_REFUSED,
                )
                .await
                .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            Ok(changed > 0)
        }
        .await;
        let outcome = match &lifted {
            Ok(true) => "lifted",
            Ok(false) => "unchanged",
            Err(_) => "unknown",
        };
        request
            .finish(json!({"action":DEFINITION_HOLD_LIFTED,"outcome":outcome}))
            .await
            .map_err(|_| {
                refused(
                    "audit-response-unavailable",
                    "the hold may be lifted; check deployment status before continuing",
                )
            })?;
        lifted.map(|_| ())
    }

    /// The live runs whose retained definition this version refuses, held or
    /// not, counted in full and listed up to `limit` by run id.
    async fn definition_refused_runs(
        &self,
        tx: &Transaction<'_>,
        limit: usize,
    ) -> Result<(i64, Vec<HeldRun>)> {
        let mut refused = self.scan_live_definitions(tx, None, true).await?;
        let count = i64::try_from(refused.len()).unwrap_or(i64::MAX);
        refused.truncate(limit);
        Ok((count, refused))
    }

    pub async fn doctor(&self) -> Result<DoctorStatus> {
        let mut client = self.client().await.map_err(unavailable)?;
        let mut tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let row = tx
            .query_one(
                &format!(
                    "SELECT database_id,schema_version,restore_hold,admissions_hold FROM {}.control WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?;
        let states = tx
            .query(
                &format!(
                    "SELECT CASE WHEN {} THEN 'attention' ELSE state END,count(*) FROM {}.runs GROUP BY 1",
                    Self::held(""),
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        let counts=tx.query_one(&format!("SELECT count(*) FILTER(WHERE uncertain),min(next_attempt_at) FILTER(WHERE state='pending') FROM {}.jobs",self.namespace),&[]).await.map_err(unavailable)?;
        let retained = tx.query_one(&format!(
            "SELECT count(*),min(r.completed_at) FROM {}.runs r WHERE {} AND r.payload_erased_at IS NULL AND r.completed_at IS NOT NULL AND NOT r.restore_review_required",
            self.namespace, self.terminal_retention_predicate()), &[]).await.map_err(unavailable)?;
        let turns = tx.query_one(&format!(
            "SELECT count(*) FILTER(WHERE last_observation->>'turn'='party'),count(*) FILTER(WHERE last_observation->>'turn'='official'),count(*) FILTER(WHERE last_observation->>'turn'='nobody'),count(*) FILTER(WHERE last_observation IS NULL) FROM {}.completion_waits WHERE follows_proposal",
            self.namespace), &[]).await.map_err(unavailable)?;
        let (held_run_count, held_runs) =
            self.definition_refused_runs(&tx, HELD_RUNS_LISTED).await?;
        let revisions = self.revisions(&tx).await?;
        let restore_review_required = tx
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.runs WHERE restore_review_required",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        let last_send_from_another_database = self
            .sent_from_another_database(&mut tx)
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        Ok(DoctorStatus {
            revisions,
            processes: self.processes().await,
            database_id: row.get(0),
            schema_version: row.get(1),
            restore_hold: row.get(2),
            admissions_hold: row.get(3),
            restore_review_required,
            audit_ready: self.security.audit.ready().await,
            states,
            uncertain: counts.get(0),
            oldest_due_at: counts.get(1),
            terminal_payloads: retained.get(0),
            oldest_terminal_payload_at: retained.get(1),
            proposal_waits_by_turn: ProposalWaitsByTurn {
                party: turns.get(0),
                official: turns.get(1),
                nobody: turns.get(2),
                unobserved: turns.get(3),
            },
            held_run_count,
            held_runs,
            last_send_from_another_database,
        })
    }
    pub async fn set_restore_hold(&self, actor: &Actor, reason: &CoordinatorReason) -> Result<()> {
        Self::operator(actor)?;
        validate_reason(reason, false)?;
        self.audited("restore-hold", actor, None, Some(reason), async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let held = self.place_restore_hold(tx).await?;
            StopLog::write_many("restore-review-required", held);
            Ok(())
        })
        .await
    }

    /// Place the restore hold for a start that sends nothing after a restore,
    /// and tell how many runs it stopped. It is `None` when the hold stands
    /// already. That hold keeps its actor, its reason, its time and every
    /// review as they are.
    ///
    /// The actor and the reason are fixed and used nowhere else, and nothing
    /// here releases a hold.
    pub(crate) async fn place_restore_hold_at_start(&self) -> Result<Option<u64>> {
        let actor = held_start_actor();
        let reason = CoordinatorReason {
            reason_code: CoordinatorReasonCode::DatabaseRestore,
            operator_reference: None,
        };
        let client = self.client().await.map_err(unavailable)?;
        let standing = client
            .query_one(&self.restore_hold_stands(), &[])
            .await
            .map_err(unavailable)?;
        drop(client);
        if standing.get(0) {
            return Ok(None);
        }
        let named = Named::default();
        self.audited_naming(
            RESTORE_HOLD_AT_START,
            &actor,
            None,
            Some(&reason),
            &named,
            async {
                let mut client = self.client().await.map_err(unavailable)?;
                let tx = client.transaction().await.map_err(unavailable)?;
                self.verify_transaction(&tx).await.map_err(unavailable)?;
                // Of two starts at the same moment, the second one sees here
                // what the first one did.
                let standing = tx
                    .query_one(&format!("{} FOR UPDATE", self.restore_hold_stands()), &[])
                    .await
                    .map_err(unavailable)?;
                if standing.get(0) {
                    named
                        .learned
                        .get_or_init(|| vec![("outcome", json!("unchanged"))]);
                    return Ok(None);
                }
                self.place_restore_hold(tx).await.map(Some)
            },
        )
        .await
    }

    /// Whether the restore hold stands, and with it the hold on new runs. The
    /// second column is the hold on new runs alone.
    pub(super) fn restore_hold_stands(&self) -> String {
        format!(
            "SELECT restore_hold AND admissions_hold,admissions_hold FROM {}.control WHERE id",
            self.namespace
        )
    }

    /// Hold everything that could go on, commit, and tell how many runs this
    /// stopped.
    async fn place_restore_hold(&self, tx: Transaction<'_>) -> Result<u64> {
        tx.execute(
            &format!(
                "UPDATE {}.control SET restore_hold=true,admissions_hold=true WHERE id",
                self.namespace
            ),
            &[],
        )
        .await
        .map_err(unavailable)?;
        // The hold stops a run that goes on. One that had stopped keeps its time.
        let update = format!("UPDATE {0}.runs r SET restore_review_required=true,state_since=CASE WHEN EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND j.step=r.step AND {1} IN ({STOP_STATES})) THEN r.state_since ELSE transaction_timestamp() END WHERE NOT r.restore_review_required AND (r.state NOT IN ('finished','cancelled','cancelled-after-effect') OR EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND (j.uncertain OR j.state IN ('pending','leased','unknown'))))",self.namespace,Self::status_state());
        let held = self
            .note_changed(
                &tx,
                &update,
                &[],
                history::kind::HELD,
                history::cause::RESTORE_REVIEW,
            )
            .await
            .map_err(unavailable)?;
        // A message that had not gone out at the time of the backup may
        // have gone out since. Its receipt decides.
        tx.execute(
            &format!(
                "UPDATE {}.run_work SET state='unknown' WHERE state='retry'",
                self.namespace
            ),
            &[],
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(held)
    }
    /// `reason` requires an `operatorReference` naming the operator's external
    /// fencing and recovery record. A database cannot observe a prior
    /// deployment or prove that it is stopped.
    pub async fn release_restore_hold(
        &self,
        actor: &Actor,
        reason: &CoordinatorReason,
    ) -> Result<()> {
        Self::operator(actor)?;
        validate_reason(reason, true)?;
        self.audited("release-restore-hold",actor,None, Some(reason),async {
            let mut client=self.client().await.map_err(unavailable)?;let tx=client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            // Serialize release with restore/cancellation I/O fences. No replay
            // is triggered by releasing this deployment-wide hold.
            tx.query_one(&format!("SELECT id FROM {}.control WHERE id FOR UPDATE",self.namespace),&[]).await.map_err(unavailable)?;
            if self.restore_has_unresolved_work(&tx).await? {return Err(refused("restore-unresolved","wait for active leases, complete fenced execution recovery for safe expired leases or cancelled evaluations, and reconcile uncertain mutations before releasing the restore hold"));}
            tx.execute(&format!("UPDATE {}.control SET restore_hold=false WHERE id AND restore_hold",self.namespace),&[]).await.map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)
        }).await
    }
    /// A trusted operator attests to complete execution history and external
    /// fencing. This does not manufacture missing history or prove it from the
    /// restored database. Leave ingress held when those facts are unknown.
    pub async fn complete_execution_recovery(
        &self,
        actor: &Actor,
        reason: &CoordinatorReason,
        execution_history_complete: bool,
        prior_deployment_fenced: bool,
    ) -> Result<()> {
        Self::operator(actor)?;
        validate_reason(reason, true)?;
        if !execution_history_complete || !prior_deployment_fenced {
            return Err(refused("restore-review-required","recover complete execution history and fence the prior deployment before clearing review"));
        }
        self.audited("complete-execution-recovery",actor,None, Some(reason),async {
            let mut client=self.client().await.map_err(unavailable)?;let tx=client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let held:bool=tx.query_one(&format!("SELECT restore_hold FROM {}.control WHERE id FOR UPDATE",self.namespace),&[]).await.map_err(unavailable)?.get(0);
            if !held{return Err(refused("restore-hold-required","enter recovery hold before attesting recovered execution history"));}
            let (held,untold)=self.hold_attested_recovery_work(&tx).await?;
            self.review_cancelled_evaluations(&tx).await?;
            // Keep review on work that can still change after this attestation.
            // In particular, a live worker may return a definite retryable
            // mutation later; its prepared Pending command must be held by a
            // subsequent recovery decision before execution can reopen.
            // Nothing runs for a run that has ended, so a doubt that it keeps
            // holds back neither its review nor the release.
            let update=format!("UPDATE {0}.runs r SET restore_review_required=false WHERE restore_review_required AND NOT EXISTS(SELECT 1 FROM {0}.jobs j WHERE j.run_id=r.run_id AND (j.state='leased' OR (j.uncertain OR j.state='unknown') AND r.state NOT IN ({ENDED_STATES})))",self.namespace);
            self.note_changed(&tx,&update,&[],history::kind::HOLD_LIFTED,history::cause::RESTORE_REVIEW).await.map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)?;
            let mut failed=BTreeMap::<_,u64>::new();
            for (outcome,code) in held {
                self.metrics.record_run_finished(outcome);
                if outcome==RunOutcome::Failed { *failed.entry(code).or_default()+=1; }
            }
            for (code,runs) in failed { StopLog::write_many(code,runs); }
            for line in &untold { self.stops.write(line); }
            Ok(())
        }).await
    }

    /// Cancellation abandons future use of an evaluation, not its unknown
    /// provider completion. Only the original current prepared evaluation can
    /// qualify; protected evidence and the spent start identity remain retained.
    async fn cancelled_evaluation_abandoned(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        require_reviewed: bool,
    ) -> Result<bool> {
        let row = tx.query_opt(&format!("SELECT r.snapshot,j.command,j.state,j.lease_expires_at>clock_timestamp(),r.cancel_requested,r.restore_review_required,j.uncertain FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step WHERE j.run_id=$1 AND j.step=$2 FOR UPDATE OF j,r",self.namespace),&[&run,&step]).await.map_err(unavailable)?;
        let Some(row) = row else { return Ok(false) };
        if !row.get::<_, bool>(4)
            || require_reviewed && row.get::<_, bool>(5)
            || !row.get::<_, bool>(6)
        {
            return Ok(false);
        }
        match row.get::<_, String>(2).as_str() {
            "unknown" | "dead-lettered" | "expired" | "delivered" => {}
            "leased" if !row.get::<_, Option<bool>>(3).unwrap_or(true) => {}
            _ => return Ok(false),
        }
        let snapshot: Option<Value> = row.get(0);
        let command: Option<Value> = row.get(1);
        let (Some(snapshot), Some(command)) = (snapshot, command) else {
            return Ok(false);
        };
        let snapshot: RunSnapshot = self.open_value(run, "snapshot", "", &snapshot)?;
        // Nothing is settled about a run whose definition cannot be read.
        let Ok(definition) = self.definition(&snapshot) else {
            return Ok(false);
        };
        let command: FrozenCommand = self.open_value(run, "command", step, &command)?;
        let Some(Step::Call { call, .. }) = definition.workflow.steps.get(step) else {
            return Ok(false);
        };
        Ok(call.operation.is_evaluation()
            && !call.operation.can_retry_after_unknown()
            && command.request().operation == call.operation
            && command.request().connection == call.connection
            && command.request().idempotency_key.is_none()
            && command.preparation().is_some_and(|bytes| !bytes.is_empty()))
    }

    /// End the restore review of one run, if it has one.
    pub(super) async fn lift_restore_review(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
    ) -> std::result::Result<(), DispatchError> {
        let update = format!(
            "UPDATE {}.runs r SET restore_review_required=false WHERE r.run_id=$1 AND r.restore_review_required",
            self.namespace
        );
        self.note_changed(
            tx,
            &update,
            &[&run],
            history::kind::HOLD_LIFTED,
            history::cause::RESTORE_REVIEW,
        )
        .await?;
        Ok(())
    }

    async fn review_cancelled_evaluations(&self, tx: &Transaction<'_>) -> Result<()> {
        let mut after = Uuid::nil();
        loop {
            let rows = tx.query(&format!("SELECT r.run_id,r.step FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id>$1 AND r.cancel_requested AND r.restore_review_required AND j.uncertain ORDER BY r.run_id LIMIT 100",self.namespace),&[&after]).await.map_err(unavailable)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let run: Uuid = row.get(0);
                let step: String = row.get(1);
                if self
                    .cancelled_evaluation_abandoned(tx, run, &step, false)
                    .await?
                {
                    self.lift_restore_review(tx, run)
                        .await
                        .map_err(unavailable)?;
                }
                after = run;
            }
        }
        Ok(())
    }

    async fn restore_has_unresolved_work(&self, tx: &Transaction<'_>) -> Result<bool> {
        let mut after = Uuid::nil();
        let mut after_step = String::new();
        loop {
            let rows = tx.query(&format!("SELECT j.run_id,j.step FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id WHERE (j.run_id,j.step)>($1,$2) AND (j.state='leased' OR r.restore_review_required OR (j.uncertain OR j.state='unknown') AND r.state NOT IN ({ENDED_STATES})) ORDER BY j.run_id,j.step LIMIT 100",self.namespace),&[&after,&after_step]).await.map_err(unavailable)?;
            if rows.is_empty() {
                return Ok(false);
            }
            for row in rows {
                let run: Uuid = row.get(0);
                let step: String = row.get(1);
                if !self
                    .cancelled_evaluation_abandoned(tx, run, &step, true)
                    .await?
                {
                    return Ok(true);
                }
                after = run;
                after_step = step;
            }
        }
    }

    // Dispatch's public claim also leases new work, and its private lapse path
    // holds every uncertain attempt. This attested product transition never
    // claims work: it holds control, then jobs, then runs, and leaves safe work
    // dead-lettered for the existing explicit same-command retry gate. Restored
    // pre-command Pending steps and prepared mutation retries also need that
    // explicit decision. Prepared safe-read retries retain their ordinary policy.
    // It returns the terminal state and code each held run was moved to, and
    // the messages that ended unsent, for the caller to count and log once its
    // transaction commits.
    async fn hold_attested_recovery_work(
        &self,
        tx: &Transaction<'_>,
    ) -> Result<(Vec<(RunOutcome, &'static str)>, Vec<StoppedRun>)> {
        let invalid = || {
            refused(
                "restore-lease-incompatible",
                "restore the exact protected snapshot and command before completing lease recovery",
            )
        };
        let eligible = "((j.state='leased' AND j.lease_expires_at<=clock_timestamp()) OR (j.state='unknown' AND j.attempt>0 AND j.delivered_at IS NULL AND j.dead_lettered_at IS NULL AND j.expired_at IS NULL AND j.attempt_started_at IS NULL AND j.lease_expires_at IS NULL AND j.lease_token IS NULL AND j.next_attempt_at IS NULL) OR j.state='pending')";
        let (mut held, mut untold) = (Vec::new(), Vec::new());
        let mut after = Uuid::nil();
        loop {
            // Lock active/unresolved jobs too, even when they cannot be held.
            // Otherwise completion could turn a live attempt into Pending
            // between this scan and clearing its run's review mark.
            let rows = tx.query(&format!("SELECT j.run_id,j.step,j.generation,j.attempt,j.lease_token,j.command,j.pure,j.state,({eligible} AND NOT j.uncertain AND NOT j.receipt_expired) FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id AND r.step=j.step WHERE j.run_id>$1 AND ({eligible} OR j.uncertain OR j.state IN ('leased','unknown')) ORDER BY j.run_id LIMIT 100 FOR UPDATE OF j", self.namespace), &[&after]).await.map_err(unavailable)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let run: Uuid = row.get(0);
                let step: String = row.get(1);
                after = run;
                if !row.get::<_, Option<bool>>(8).unwrap_or(false) {
                    continue;
                }
                // Acquire the run only after its job, matching Dispatch finish
                // and cancellation. No current worker can change this pair.
                let current = tx.query_one(&format!("SELECT step,snapshot,cancel_requested FROM {}.runs WHERE run_id=$1 FOR UPDATE", self.namespace), &[&run]).await.map_err(unavailable)?;
                if current.get::<_, String>(0) != step {
                    return Err(invalid());
                }
                let sealed_snapshot = current.get::<_, Option<Value>>(1).ok_or_else(invalid)?;
                let snapshot: RunSnapshot = self
                    .open_value(run, "snapshot", "", &sealed_snapshot)
                    .map_err(|_| invalid())?;
                let definition = self.definition(&snapshot).ok();
                let sealed: Option<Value> = row.get(5);
                let command: Option<FrozenCommand> = sealed
                    .as_ref()
                    .map(|value| self.open_value(run, "command", &step, value))
                    .transpose()
                    .map_err(|_| invalid())?;
                let pure: bool = row.get(6);
                let pending = row.get::<_, String>(7) == "pending";
                let safe = match definition.as_ref().map(|d| d.workflow.steps.get(&step)) {
                    // Without the definition the saved command tells what the
                    // step does. The sweep of held runs ends a run whose cancel
                    // was asked before.
                    None => {
                        !current.get::<_, bool>(2)
                            && (pending
                                || command
                                    .as_ref()
                                    .is_none_or(|command| command.request().operation.is_read()))
                    }
                    Some(Some(Step::Call { call, .. })) => {
                        if pure
                            || command.as_ref().is_some_and(|command| {
                                command.request().operation != call.operation
                                    || command.request().connection != call.connection
                            })
                        {
                            return Err(invalid());
                        }
                        // The worker freezes before recording remote dispatch intent.
                        // Under complete authoritative history and fencing,
                        // an absent command is still pre-I/O, even for a mutation
                        // or model evaluation.
                        if pending {
                            command.is_none() || call.operation.has_dispatch_risk()
                        } else {
                            call.operation.is_read() || command.is_none()
                        }
                    }
                    Some(Some(Step::WaitUntil { .. } | Step::WaitFor { .. })) => {
                        // Waits have no remote effect, but their original
                        // deadline still applies, so Dispatch marks them non-pure.
                        // A wait-for reads a result and freezes no command.
                        if pure || command.is_some() {
                            return Err(invalid());
                        }
                        true
                    }
                    Some(Some(Step::Choose { .. } | Step::Finish { .. })) => {
                        if !pure || command.is_some() {
                            return Err(invalid());
                        }
                        true
                    }
                    Some(None) => return Err(invalid()),
                };
                if !safe {
                    continue;
                }
                let failure_code = if pending && command.is_none() {
                    "restore-pre-command-held"
                } else if pending {
                    "restore-prepared-retry-held"
                } else {
                    "restore-safe-lease-expired"
                };
                // Preserve the original command, generation, attempt, deadline
                // and input. Clearing the token and leased state fences a prior
                // paused worker; only a separate explicit replay may run again.
                let changed = tx.execute(&format!("UPDATE {}.jobs j SET state='dead-lettered',next_attempt_at=NULL,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=NULL,expired_at=NULL,dead_lettered_at=clock_timestamp(),failure_code=$7,failure_path=NULL,hold_detail=NULL,updated_at=clock_timestamp() WHERE j.run_id=$1 AND j.step=$2 AND j.generation=$3 AND j.attempt=$4 AND j.lease_token IS NOT DISTINCT FROM $5 AND j.state=$6 AND {eligible} AND NOT j.uncertain AND NOT j.receipt_expired", self.namespace), &[&run,&step,&row.get::<_,i64>(2),&row.get::<_,i16>(3),&row.get::<_,Option<Uuid>>(4),&row.get::<_,String>(7),&failure_code]).await.map_err(unavailable)?;
                if changed != 1 {
                    return Err(invalid());
                }
                let state = if current.get::<_, bool>(2) {
                    RunOutcome::Cancelled
                } else {
                    RunOutcome::Failed
                };
                tx.execute(&format!("UPDATE {}.runs SET state=$2,failure_code=$3,failure_path=NULL,completed_at=clock_timestamp(),state_since=transaction_timestamp() WHERE run_id=$1",self.namespace),&[&run,&state.as_str(),&failure_code]).await.map_err(unavailable)?;
                if state == RunOutcome::Cancelled {
                    self.deadline_handover(tx, run, &step, &sealed_snapshot)
                        .await
                        .map_err(unavailable)?;
                }
                untold.extend(
                    self.end_waits(tx, run, &step, None)
                        .await
                        .map_err(unavailable)?,
                );
                self.note_state(tx, run).await.map_err(unavailable)?;
                held.push((state, failure_code));
            }
        }
        Ok((held, untold))
    }

    fn no_external_calls_after(definition: &Definition, start: &str) -> bool {
        let mut pending = vec![start];
        let mut visited = std::collections::BTreeSet::new();
        while let Some(step) = pending.pop() {
            if !visited.insert(step) {
                continue;
            }
            match definition.workflow.steps.get(step) {
                // A wait-for reads its result from the product that owns it.
                Some(Step::Call { .. } | Step::WaitFor { .. }) | None => return false,
                Some(Step::Choose { cases, .. }) => {
                    pending.extend(cases.values().map(String::as_str))
                }
                Some(Step::WaitUntil { next, .. }) => {
                    pending.push(next.as_str());
                    if let Some(deadline) = &definition.workflow.service_deadline {
                        pending.push(deadline.next.as_str());
                    }
                }
                Some(Step::Finish { .. }) => {}
            }
        }
        true
    }

    pub async fn release_admission_hold(
        &self,
        actor: &Actor,
        reason: &CoordinatorReason,
        admission_history_complete: bool,
        prior_deployment_fenced: bool,
    ) -> Result<()> {
        Self::operator(actor)?;
        validate_reason(reason, true)?;
        if !admission_history_complete || !prior_deployment_fenced {
            return Err(refused(
                "restore-admissions-held",
                "complete admission history and fence the prior deployment before enabling starts",
            ));
        }
        self.audited("release-admission-hold", actor, None, Some(reason), async {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            let row = tx
                .query_one(
                    &format!(
                        "SELECT restore_hold FROM {}.control WHERE id FOR UPDATE",
                        self.namespace
                    ),
                    &[],
                )
                .await
                .map_err(unavailable)?;
            if row.get::<_, bool>(0) {
                return Err(refused(
                    "restore-hold",
                    "reconcile known work and release the execution hold first",
                ));
            }
            tx.execute(
                &format!(
                    "UPDATE {}.control SET admissions_hold=false WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)
        })
        .await
    }

    fn validate_retention_limit(limit: u32) -> Result<()> {
        if !(1..=100).contains(&limit) {
            return Err(refused(
                "retention-invalid",
                "choose a past cutoff and a limit between 1 and 100",
            ));
        }
        Ok(())
    }

    async fn validate_retention_cutoff(tx: &Transaction<'_>, before: DateTime<Utc>) -> Result<()> {
        let database_now: DateTime<Utc> = tx
            .query_one("SELECT transaction_timestamp()", &[])
            .await
            .map_err(unavailable)?
            .get(0);
        if before > database_now {
            return Err(refused(
                "retention-invalid",
                "choose a past cutoff and a limit between 1 and 100",
            ));
        }
        Ok(())
    }

    fn retention_eligible_predicate(&self, before_param: &str) -> String {
        format!(
            "r.completed_at<{before_param} AND {} AND r.payload_erased_at IS NULL AND NOT r.restore_review_required",
            self.terminal_retention_predicate()
        )
    }

    pub async fn preview_terminal_retention(
        &self,
        before: DateTime<Utc>,
        limit: u32,
        actor: &Actor,
    ) -> Result<u64> {
        Self::operator(actor)?;
        self.audited("retention-preview", actor, None, None, async {
            Self::validate_retention_limit(limit)?;
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            Self::validate_retention_cutoff(&tx, before).await?;
            let eligible: i64 = tx
                .query_one(
                    &format!(
                        "SELECT count(*) FROM (SELECT 1 FROM {}.runs r WHERE {} LIMIT $2) AS eligible",
                        self.namespace,
                        self.retention_eligible_predicate("$1")
                    ),
                    &[&before, &i64::from(limit)],
                )
                .await
                .map_err(unavailable)?
                .get(0);
            let eligible = u64::try_from(eligible)
                .map_err(|_| unavailable("negative retention preview count"))?;
            tx.commit().await.map_err(unavailable)?;
            Ok(eligible)
        })
        .await
    }

    pub async fn retain_terminal(
        &self,
        before: DateTime<Utc>,
        limit: u32,
        actor: &Actor,
    ) -> Result<u64> {
        Self::operator(actor)?;
        self.audited("retention", actor, None, None, async {
            Self::validate_retention_limit(limit)?;
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            self.verify_transaction(&tx).await.map_err(unavailable)?;
            Self::validate_retention_cutoff(&tx, before).await?;
            let rows = tx
                .query(
                    &format!(
                        "SELECT r.run_id FROM {}.runs r WHERE {} ORDER BY r.completed_at,r.run_id LIMIT $2",
                        self.namespace,
                        self.retention_eligible_predicate("$1")
                    ),
                    &[&before, &i64::from(limit)],
                )
                .await
                .map_err(unavailable)?;
            let candidates: Vec<Uuid> = rows.iter().map(|row| row.get(0)).collect();
            if candidates.is_empty() {
                tx.commit().await.map_err(unavailable)?;
                return Ok(0);
            }
            // Same job-then-run order as Dispatch and cancellation, ordered
            // deterministically across the batch. Recheck eligibility after
            // locking; a stale candidate is never erased.
            tx.query(
                &format!(
                    "SELECT run_id,step FROM {}.jobs WHERE run_id=ANY($1::uuid[]) ORDER BY run_id,step FOR UPDATE",
                    self.namespace
                ),
                &[&candidates],
            )
            .await
            .map_err(unavailable)?;
            let eligible_rows = tx
                .query(
                    &format!(
                        "SELECT r.run_id FROM {}.runs r WHERE r.run_id=ANY($1::uuid[]) AND {} ORDER BY r.run_id FOR UPDATE",
                        self.namespace,
                        self.retention_eligible_predicate("$2")
                    ),
                    &[&candidates, &before],
                )
                .await
                .map_err(unavailable)?;
            let eligible: Vec<Uuid> = eligible_rows.iter().map(|row| row.get(0)).collect();
            if eligible.is_empty() {
                tx.commit().await.map_err(unavailable)?;
                return Ok(0);
            }
            let erased = tx
                .execute(
                    &format!(
                        "UPDATE {}.runs SET snapshot=NULL,input=NULL,outputs=NULL,terminal_output=NULL,case_reference=NULL,case_reference_key=NULL,payload_erased_at=transaction_timestamp() WHERE run_id=ANY($1::uuid[])",
                        self.namespace
                    ),
                    &[&eligible],
                )
                .await
                .map_err(unavailable)?;
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET command=NULL,sent=NULL,hold_detail=NULL WHERE run_id=ANY($1::uuid[])",
                    self.namespace
                ),
                &[&eligible],
            )
            .await
            .map_err(unavailable)?;
            tx.execute(
                &format!(
                    "DELETE FROM {}.completion_waits WHERE run_id=ANY($1::uuid[])",
                    self.namespace
                ),
                &[&eligible],
            )
            .await
            .map_err(unavailable)?;
            tx.execute(&format!("DELETE FROM {}.run_work WHERE run_id=ANY($1::uuid[])",self.namespace),&[&eligible]).await.map_err(unavailable)?;
            self.erase_history(&tx, &eligible).await?;
            tx.commit().await.map_err(unavailable)?;
            Ok(erased)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{tests::verified_page_caller, Caller};
    use registry_platform_audit::AuditPhase;
    use registry_platform_oidc::call_context::ActingForContext;

    #[test]
    fn a_live_binding_refusal_lists_at_most_twenty_runs_outside_its_text() {
        assert!(BindingConflicts::default().refuse_any().is_ok());

        let runs: Vec<_> = (1..=21).map(Uuid::from_u128).collect();
        let definition = crate::definition::Definition::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/delayed-follow-up"),
        )
        .unwrap();
        let mut conflicts = BindingConflicts::default();
        for run in &runs {
            conflicts.add(*run, &definition.workflow);
        }
        let refusal = conflicts.refuse_any().unwrap_err();
        assert_eq!(refusal.code, "live-binding-conflict");
        assert!(!refusal.to_string().contains(&runs[0].to_string()));
        let connections: Vec<_> = definition.workflow.connections.keys().collect();
        assert_eq!(
            refusal.conflicting_runs(),
            Some(&json!({
                "total": 21,
                "runIds": runs[..20],
                "workflows": {"delayed-follow-up": {"runs": 21, "connections": connections}}
            }))
        );
    }

    fn actor(subject: &str, operator: bool) -> Actor {
        Actor {
            issuer: "https://issuer.example.test".to_owned(),
            subject: subject.to_owned(),
            client_id: "client".to_owned(),
            operator,
        }
    }

    #[test]
    fn the_identity_of_a_held_start_is_no_operator() {
        let refusal = Store::operator(&held_start_actor()).unwrap_err();
        assert_eq!(refusal.code, "access.denied");
    }

    #[test]
    fn starter_actor_is_the_verified_caller_and_never_input() {
        let caller = actor("verified-starter", false);
        let party = crate::definition::PartyInput {
            input: "/request/company".into(),
        };
        let company = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let input = json!({
            "request": {"company": company},
            "actor": {"issuer": "input-issuer", "subject": "input-subject"},
            "party": "00000000-0000-4000-8000-000000000002"
        });

        let pair = ActingForPair::starter(&caller, &party, &input).unwrap();
        assert_eq!(pair.issuer, caller.issuer);
        assert_eq!(pair.subject, caller.subject);
        assert_eq!(pair.party, company);
        assert_eq!(pair.basis, ActingForBasis::Starter);
    }

    #[tokio::test]
    async fn context_start_without_a_party_step_is_refused() {
        let mut definition = load_project(&read_project());
        // Simulate a workflow that slipped past authoring checks.
        definition.workflow.acting_for = Some(ActingFor::Context {});
        let caller = verified_page_caller("page-user", Some(signed_party())).await;
        for context in [None, caller.call_context.as_ref()] {
            let Err(error) =
                ActingForPair::for_start(&definition, &caller.actor, &json!({}), context, None)
            else {
                panic!("a context start needs a party call to check the register")
            };
            assert_eq!(error.code, "call-context.required");
            assert_eq!(
                crate::http::problem(error).status(),
                axum::http::StatusCode::BAD_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn context_without_party_is_refused() {
        let (service, paired) = service_and_party_definitions(json!({"type":"context"}));
        let caller = actor("verified-starter", false);
        let input = json!({
            "collection": "companies",
            "recordId": "00000000-0000-4000-8000-000000000001",
            "actor": "input-subject",
            "party": "00000000-0000-4000-8000-000000000002"
        });
        assert!(
            ActingForPair::for_start(&service, &caller, &input, None, None)
                .unwrap()
                .is_none()
        );
        let Err(error) = ActingForPair::for_start(&paired, &caller, &input, None, None) else {
            panic!("a caller and input cannot supply a verified context pair")
        };
        assert_eq!(error.code, "call-context.required");
        let (status, body, counters, log) = crate::http::refusal_recording_tests::refused_in(
            error,
            registry_platform_config::Posture::Development,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "call-context.required");
        assert!(body.get("failedCheck").is_none());
        assert!(log.contains("credential-missing"));
        assert!(log.contains("call-context.required"));
        assert!(
            counters.contains("coordinator_request_refusals_total{check=\"credential-missing\"} 1")
        );
        for value in [
            caller.subject.as_str(),
            "input-subject",
            input["party"].as_str().unwrap(),
        ] {
            assert!(!log.contains(value));
            assert!(!body.to_string().contains(value));
        }
    }

    fn closed_store_with_journal() -> (Store, tempfile::NamedTempFile) {
        let journal = tempfile::NamedTempFile::new().unwrap();
        let namespace = "coordinator_admission";
        let pool = Pool::builder(Manager::new(tokio_postgres::Config::new(), NoTls))
            .build()
            .unwrap();
        pool.close();
        let keys = StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap();
        let admission_key_marker: Arc<str> =
            Arc::from(keys.commitment("admission-key-custody", &[namespace.as_bytes()]));
        let store = Store {
            pool,
            database: namespace.into(),
            namespace: namespace.into(),
            table: job_table(namespace).unwrap(),
            replay_binding: None,
            replay_actor: None,
            replay_reason: None,
            replay_named: None,
            replay_due: None,
            security: Arc::new(StoreSecurity {
                database_id: namespace.into(),
                keys,
                audit: AuditWriter::from_line_sink_without_posture(Box::new(
                    journal.reopen().unwrap(),
                )),
                audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                    vec![0x33; 32],
                ))
                .unwrap(),
            }),
            admission_key_marker,
            flows_digest: None,
            settings: None,
            session: None,
            connections: Arc::default(),
            definitions: Arc::new(DefinitionCache::new(DEFINITION_CACHE_LIMIT)),
            metrics: Arc::default(),
            stops: Arc::default(),
            recording: false,
            settling: Arc::default(),
        };
        (store, journal)
    }

    #[tokio::test]
    async fn missing_context_is_audited_once_per_owned_start_before_database_access() {
        let (store, journal) = closed_store_with_journal();
        let (_, definition) = service_and_party_definitions(json!({"type":"context"}));
        let caller = actor("verified-starter", false);
        let runtime = single_flow_runtime();
        let input = json!({"party":"input-canary"});
        for result in [
            store
                .admit_owned(&definition, input.clone(), &caller, "key", "binding")
                .await,
            store
                .admit_runtime_owned(
                    &definition,
                    input.clone(),
                    &caller,
                    "key",
                    "binding",
                    &runtime,
                    &definition.digest,
                )
                .await,
            store
                .admit_owned_with_binding(
                    &definition,
                    input,
                    &caller,
                    None,
                    "key",
                    async {
                        crate::deployment::check(&store, &runtime, "digest").await?;
                        runtime.binding_digest_for(&definition.workflow)
                    },
                    Some(&runtime),
                    &definition.digest,
                )
                .await,
        ] {
            assert_eq!(result.unwrap_err().code, "call-context.required");
        }
        let content = std::fs::read_to_string(journal.path()).unwrap();
        assert!(!content.contains("input-canary"));
        assert!(!content.contains(&caller.subject));
        let entries: Vec<_> = content
            .lines()
            .map(|line| parse_audit_entry(line.as_bytes()).unwrap())
            .collect();
        assert_eq!(entries.len(), 6);
        for pair in entries.chunks_exact(2) {
            assert_eq!(pair[0].phase, AuditPhase::Request);
            assert_eq!(pair[0].record["action"], "admit");
            assert!(pair[0].record.get("callContext").is_none());
            assert_eq!(pair[1].phase, AuditPhase::Response);
            assert_eq!(pair[1].correlation, pair[0].correlation);
            assert_eq!(
                pair[1].record,
                json!({"action":"admit","outcome":"unknown"})
            );
        }
    }

    #[test]
    fn party_admission_requires_a_pair_from_the_declared_source() {
        let (service, starter) = service_and_starter_definitions();
        let (_, context) = service_and_party_definitions(json!({"type":"context"}));
        let starter_pair = ActingForPair {
            issuer: "issuer".into(),
            subject: "starter".into(),
            party: Uuid::from_u128(1),
            basis: ActingForBasis::Starter,
        };
        let context_pair = ActingForPair {
            basis: ActingForBasis::Context,
            ..starter_pair.clone()
        };

        let mut service_only = service.workflow;
        ActingForPair::validate_admission(&service_only, None).unwrap();
        for (definition, expected, other) in [
            (&starter, &starter_pair, &context_pair),
            (&context, &context_pair, &starter_pair),
        ] {
            service_only
                .acting_for
                .clone_from(&definition.workflow.acting_for);
            ActingForPair::validate_admission(&service_only, None).unwrap();
            ActingForPair::validate_admission(&definition.workflow, Some(expected)).unwrap();
            for pair in [None, Some(other)] {
                let error =
                    ActingForPair::validate_admission(&definition.workflow, pair).unwrap_err();
                assert_eq!(error.code, "admission-invalid");
            }
        }
    }

    fn service_and_starter_definitions() -> (Definition, Definition) {
        service_and_party_definitions(json!({"type":"starter","party":{"input":"/recordId"}}))
    }

    fn service_and_party_definitions(acting_for: Value) -> (Definition, Definition) {
        let mut project = read_project();
        let service = load_project(&project);
        project["workflow"]["actingFor"] = acting_for;
        project["workflow"]["steps"]["read"]["as"] = json!("party");
        (service, load_project(&project))
    }

    fn load_project(project: &Value) -> Definition {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        Definition::load(root.path()).unwrap()
    }

    fn read_project() -> Value {
        json!({
            "apiVersion": crate::authoring::API_VERSION, "kind": "CoordinatorProject",
            "project": {"id":"party-custody","version":"1"},
            "operations": {"read":{"uses":"breg.read-record/v1","connection":"records"}},
            "workflow": {
                "input":true, "deadlineSeconds":300, "start":"read",
                "steps":{
                    "read":{"type":"call","operation":"read","input":{"type":"input"},"next":"done"},
                    "done":{"type":"finish","outcome":"done"}
                },
                "outcomes":{"done":{"type":"null"}}
            }
        })
    }

    fn single_flow_runtime() -> RuntimeConfig {
        RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(
                include_str!("../../../../products/coordinator/examples/single-flow-runtime.yaml"),
                |_| None,
            )
            .unwrap()
            .config
    }

    const REGISTER: &str = "urn:example:records";

    fn signed_party() -> ActingForContext {
        ActingForContext {
            register: REGISTER.into(),
            party: "cb09f155-43be-4c39-9367-2d38b74587c9".into(),
        }
    }

    #[tokio::test]
    async fn starter_start_ignores_a_signed_party_and_seals_the_input_party() {
        let (_, starter) = service_and_starter_definitions();
        let (store, _journal) = closed_store_with_journal();
        let company = "00000000-0000-4000-8000-000000000001";
        let input = json!({"collection":"companies", "recordId":company});
        for selection in [
            ActingForContext {
                party: company.into(),
                ..signed_party()
            },
            signed_party(),
        ] {
            let caller = verified_page_caller("page-user", Some(selection.clone())).await;
            let context = caller.call_context.as_ref().unwrap();
            assert_eq!(context.acting_for.as_ref(), Some(&selection));
            let pair =
                ActingForPair::for_start(&starter, &caller.actor, &input, Some(context), None)
                    .unwrap();

            // Exercise pair custody with opaque workflow text.
            let run = Uuid::new_v4();
            let snapshot = RunSnapshot::new("workflow".into(), pair.as_ref());
            let sealed = store.seal(run, "snapshot", "", &snapshot).unwrap();
            let RunSnapshot::Paired(_, pair) =
                store.open_value(run, "snapshot", "", &sealed).unwrap()
            else {
                panic!("the starter snapshot must retain the verified pair")
            };
            assert_eq!(pair.issuer, caller.actor.issuer);
            assert_eq!(pair.subject, caller.actor.subject);
            assert_eq!(pair.party.to_string(), company);
            assert_eq!(pair.basis, ActingForBasis::Starter);
        }
    }

    #[tokio::test]
    async fn a_signed_party_leaves_the_run_unpaired_without_acting_for() {
        let service = load_project(&read_project());
        let caller = verified_page_caller("page-user", Some(signed_party())).await;
        let context = caller.call_context.as_ref().unwrap();
        assert_eq!(context.acting_for, Some(signed_party()));
        let input = json!({"collection":"companies", "recordId":signed_party().party});
        let pair =
            ActingForPair::for_start(&service, &caller.actor, &input, Some(context), None).unwrap();
        assert!(pair.is_none());
    }

    fn context_pair(caller: &Caller, resources: [&str; 2]) -> Result<Option<ActingForPair>> {
        let mut project = read_project();
        project["operations"]["verify"] =
            json!({"uses":"breg.read-record/v1", "connection":"checks"});
        project["workflow"]["actingFor"] = json!({"type":"context"});
        let steps = &mut project["workflow"]["steps"];
        steps["read"]["as"] = json!("party");
        steps["verify"] = steps["read"].clone();
        steps["verify"]["operation"] = json!("verify");
        steps["read"]["next"] = json!("verify");
        let definition = load_project(&project);

        let mut runtime = single_flow_runtime();
        for (name, resource) in ["records", "checks"].into_iter().zip(resources) {
            let mut binding = runtime.connections["applications"].clone();
            binding.authorization_mut().unwrap().resource = resource.into();
            runtime.connections.insert(name.into(), binding);
        }
        runtime.validate_workflow(&definition.workflow).unwrap();
        let input = json!({
            "actor": {"issuer":"input-issuer","subject":"input-subject"},
            "party":"00000000-0000-4000-8000-000000000002"
        });
        ActingForPair::for_start(
            &definition,
            &caller.actor,
            &input,
            caller.call_context.as_ref(),
            Some(&runtime),
        )
    }

    #[tokio::test]
    async fn context_pair_uses_the_signed_person_and_party() {
        for subject in ["!", &"!~".repeat(256)] {
            let caller = verified_page_caller(subject, Some(signed_party())).await;
            let pair = context_pair(&caller, [REGISTER; 2]).unwrap().unwrap();
            assert_eq!(pair.issuer, "https://login.example.test");
            assert_eq!(pair.subject, subject);
            assert_ne!(pair.issuer, caller.actor.issuer);
            assert_ne!(pair.subject, caller.actor.subject);
            assert_eq!(pair.party.to_string(), signed_party().party);
            assert_eq!(pair.basis, ActingForBasis::Context);
        }
    }

    #[tokio::test]
    async fn a_nil_signed_party_is_refused_only_for_context_starts() {
        let selection = ActingForContext {
            party: Uuid::nil().to_string(),
            ..signed_party()
        };
        let caller = verified_page_caller("person", Some(selection.clone())).await;
        let context = caller.call_context.as_ref().unwrap();
        assert!(context.acting_for.as_ref() == Some(&selection));

        let (service, starter) = service_and_starter_definitions();
        let company = Uuid::from_u128(1);
        let input = json!({"collection":"companies", "recordId":company});
        let start = |definition| {
            ActingForPair::for_start(definition, &caller.actor, &input, Some(context), None)
        };
        assert!(start(&service).unwrap().is_none());
        let pair = start(&starter).unwrap().unwrap();
        assert!(pair.party == company);

        let Err(error) = context_pair(&caller, [REGISTER; 2]) else {
            panic!("a context start must refuse a nil party")
        };
        assert_eq!(error.code, "call-context.invalid");
        assert_eq!(
            crate::http::problem(error).status(),
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn context_pair_requires_a_visible_ascii_subject() {
        for subject in ["a b", "é", &"a".repeat(513)] {
            let caller = verified_page_caller(subject, Some(signed_party())).await;
            let Err(error) = context_pair(&caller, [REGISTER; 2]) else {
                panic!("an invalid signed subject must be refused")
            };
            assert_eq!(error.code, "request.acting-for-invalid");
        }
    }

    #[tokio::test]
    async fn context_pair_checks_each_party_resource() {
        let caller = verified_page_caller("page-user", Some(signed_party())).await;
        let other = "urn:example:other";
        for resources in [[REGISTER, other], [other, REGISTER]] {
            let Err(error) = context_pair(&caller, resources) else {
                panic!("the signed register must match both party calls")
            };
            assert_eq!(error.code, "call-context.invalid");
        }
    }

    #[tokio::test]
    async fn wrong_register_is_audited_before_resolving_the_binding() {
        let (store, journal) = closed_store_with_journal();
        let (_, definition) = service_and_party_definitions(json!({"type":"context"}));
        let mut runtime = single_flow_runtime();
        runtime.connections.insert(
            "records".into(),
            runtime.connections["applications"].clone(),
        );
        runtime.validate_workflow(&definition.workflow).unwrap();
        let caller = verified_page_caller("page-user", Some(signed_party())).await;
        let error = crate::access::REQUEST_CALL_CONTEXT
            .scope(Default::default(), async {
                caller.prepare_request_audit();
                store
                    .admit_owned_with_binding::<String>(
                        &definition,
                        json!({}),
                        &caller.actor,
                        caller.call_context.as_ref(),
                        "key",
                        async { panic!("a mismatched register must refuse before binding") },
                        Some(&runtime),
                        &definition.digest,
                    )
                    .await
                    .unwrap_err()
            })
            .await;
        assert_eq!(error.code, "call-context.invalid");
        assert!(matches!(
            error.refusal_detail.as_deref(),
            Some(crate::error::RefusalDetail::Remedy(
                "acting-for-register-mismatch"
            ))
        ));
        let content = std::fs::read_to_string(journal.path()).unwrap();
        let entries: Vec<_> = content
            .lines()
            .map(|line| parse_audit_entry(line.as_bytes()).unwrap())
            .collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].phase, AuditPhase::Request);
        assert_eq!(entries[0].record["action"], "admit");
        assert_eq!(entries[1].phase, AuditPhase::Response);
        assert_eq!(entries[1].correlation, entries[0].correlation);
        for entry in &entries {
            assert!(entry.record.get("callContext").is_none());
        }
        assert_eq!(
            entries[1].record,
            json!({"action":"admit","outcome":"unknown"})
        );
    }

    #[tokio::test]
    async fn context_pair_requires_a_signed_party_even_when_input_names_one() {
        let mut caller = verified_page_caller("page-user", None).await;
        assert!(caller.call_context.is_some());
        for context in [caller.call_context.take(), None] {
            caller.call_context = context;
            let Err(error) = context_pair(&caller, [REGISTER; 2]) else {
                panic!("input cannot supply the missing context or party")
            };
            assert_eq!(error.code, "call-context.required");
        }
    }

    async fn assert_starter_refusal(subject: &str, party: &str) {
        let (_, paired) = service_and_starter_definitions();
        let caller = Actor {
            client_id: "starter-client-canary".into(),
            ..actor(subject, false)
        };
        let input = json!({"collection": "companies", "recordId": party});
        let Err(error) = ActingForPair::for_start(&paired, &caller, &input, None, None) else {
            panic!("an invalid starter pair must be refused")
        };
        let message = error.to_string();
        let response = crate::http::problem(error);
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], 400);
        assert_eq!(body["code"], "request.acting-for-invalid");
        let document = body.to_string();
        for value in [
            caller.issuer.as_str(),
            caller.client_id.as_str(),
            subject,
            party,
            "companies",
        ] {
            assert!(!message.contains(value));
            assert!(!document.contains(value));
        }
    }

    #[tokio::test]
    async fn starter_start_refuses_a_nil_party() {
        assert_starter_refusal("verified-starter", &Uuid::nil().to_string()).await;
    }

    #[tokio::test]
    async fn start_refuses_a_noncanonical_party() {
        assert_starter_refusal("verified-starter", "invalid-party-canary").await;
        assert_starter_refusal("verified-starter", "ABCDEF00-0000-4000-8000-000000000001").await;
    }

    #[tokio::test]
    async fn start_refuses_a_non_ascii_actor_subject() {
        assert_starter_refusal("vérified-starter", "abcdef00-0000-4000-8000-000000000001").await;
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn pair_is_sealed_and_erased_with_the_payload() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use registry_platform_crypto::sealed_value::{open, Context};

        fn contains_pair(value: &Value, pair: &Value) -> bool {
            value == pair
                || match value {
                    Value::Object(map) => map.values().any(|v| contains_pair(v, pair)),
                    Value::Array(items) => items.iter().any(|v| contains_pair(v, pair)),
                    _ => false,
                }
        }

        let (service, paired) = service_and_starter_definitions();
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let client = store.client().await.unwrap();
        let caller = actor("verified-starter", false);
        let bytes =
            br#"{"collection":"companies","recordId":"00000000-0000-4000-8000-000000000001"}"#;
        let input: Value = serde_json::from_slice(bytes).unwrap();
        let company = input["recordId"].as_str().unwrap();
        let result: Result<()> = async {
            let original = store
                .admit_owned(&service, input.clone(), &caller, "service", "binding")
                .await?;
            let sealed: Value = client
                .query_one("SELECT input FROM runs WHERE run_id=$1", &[&original])
                .await
                .unwrap()
                .get(0);
            // Open with Store::connect's synthetic custody before JSON decoding
            // so a change to the original unpaired bytes cannot go unnoticed.
            let envelope = STANDARD
                .decode(sealed["sealedCoordinatorV1"].as_str().unwrap())
                .unwrap();
            let plaintext = open(
                &[0x11; 32],
                &Context {
                    domain: "registry-coordinator/state/v1",
                    scope: &[&namespace, &original.to_string(), "input", ""],
                    key_version: 1,
                },
                &envelope,
            )
            .unwrap();
            assert_eq!(plaintext.as_slice(), bytes);

            let run = store
                .admit_owned(&paired, input.clone(), &caller, "party", "binding")
                .await?;
            let row: Value = client
                .query_one("SELECT to_jsonb(r) FROM runs r WHERE run_id=$1", &[&run])
                .await
                .unwrap()
                .get(0);
            let stored = row.to_string();
            for value in [caller.issuer.as_str(), caller.subject.as_str(), company] {
                assert!(!stored.contains(value));
            }
            let pair = json!({"issuer":caller.issuer, "subject":caller.subject,
                "party":company, "basis":"starter"});
            let mut found = false;
            for purpose in ["snapshot", "input", "outputs"] {
                let opened: Value = store.open_value(run, purpose, "", &row[purpose])?;
                found |= contains_pair(&opened, &pair);
            }
            assert!(
                found,
                "the encrypted run payload must retain the starter pair"
            );

            let operator = actor("operator", true);
            let reason = CoordinatorReason {
                reason_code: crate::reason::CoordinatorReasonCode::RequestWithdrawn,
                operator_reference: None,
            };
            store.cancel_owned(run, &operator, &reason).await?;
            let cutoff = client
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(store.retain_terminal(cutoff, 1, &operator).await?, 1);
            let erased: bool = client
                .query_one(
                    "SELECT snapshot IS NULL AND input IS NULL AND outputs IS NULL
                     AND terminal_output IS NULL AND payload_erased_at IS NOT NULL
                     FROM runs WHERE run_id=$1",
                    &[&run],
                )
                .await
                .unwrap()
                .get(0);
            assert!(erased);
            Ok(())
        }
        .await;
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
        result.unwrap();
    }

    #[test]
    fn starter_requires_a_canonical_party_and_a_visible_ascii_subject() {
        let party = crate::definition::PartyInput {
            input: "/company".into(),
        };
        let caller = actor("starter", false);
        for input in [
            json!({}),
            json!({"company": 1}),
            json!({"company": "not-a-uuid"}),
            json!({"company": "ABCDEF00-0000-4000-8000-000000000001"}),
            json!({"company": "abcdef00000040008000000000000001"}),
        ] {
            assert!(ActingForPair::starter(&caller, &party, &input).is_none());
        }

        let input = json!({"company": "abcdef00-0000-4000-8000-000000000001"});
        for subject in ["", "a b", "a\n", "a\u{7f}", "é", &"a".repeat(513)] {
            assert!(ActingForPair::starter(&actor(subject, false), &party, &input).is_none());
        }
        assert!(ActingForPair::starter(&actor(&"!~".repeat(256), false), &party, &input).is_some());
    }

    #[test]
    fn a_caller_without_the_operator_policy_is_refused_under_operation() {
        let error = Store::operator(&actor("subject", false)).unwrap_err();
        assert_eq!(error.code, "access.denied");
        assert_eq!(error.check, Some(FailedCheck::Operation));
        assert!(Store::operator(&actor("subject", true)).is_ok());
    }

    #[test]
    fn retention_limit_bounds_accept_one_through_hundred_only() {
        for invalid in [0, 101, u32::MAX] {
            let error = Store::validate_retention_limit(invalid).unwrap_err();
            assert_eq!(error.code, "retention-invalid");
        }
        for valid in [1, 50, 100] {
            assert!(Store::validate_retention_limit(valid).is_ok());
        }
    }

    #[test]
    fn an_identity_outside_the_bound_is_refused_under_access_profile_with_403() {
        for subject in ["", &"s".repeat(513)] {
            let error = bounded_identity(&actor(subject, false)).unwrap_err();
            assert_eq!(error.code, "access.denied");
            assert_eq!(error.check, Some(FailedCheck::AccessProfile));
            let response = crate::http::problem(error);
            assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
            assert!(response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none());
        }
        assert!(bounded_identity(&actor(&"s".repeat(512), false)).is_ok());
    }
}
