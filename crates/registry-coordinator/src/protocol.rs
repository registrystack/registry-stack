// SPDX-License-Identifier: Apache-2.0
//! The small boundary between durable execution and maintained product clients.

use async_trait::async_trait;
use registry_platform_dispatch::postgres::Fence;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use crate::brake::Asks;
use crate::store::{CallPermit, Sending};

/// Recovery distinguishes repeatable calls from effects that cannot be repeated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecoverySemantics {
    ReadAgain,
    SameCommandAndReceipt,
    SameCommand,
    /// An ambiguous dispatch stays held because identical request bytes cannot
    /// establish a safe resend for this effect.
    HoldAfterDispatch,
}

macro_rules! registered_operations {
    ($($name:ident => $id:literal, $metadata:expr, $schema:ident;)+) => {
        /// An operation resolved from the reviewed binding catalog. An identifier alone
        /// grants no product authority and cannot register an arbitrary HTTP operation.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum Operation {
            $($name,)+
        }

        impl Operation {
            pub fn parse(identifier: &str) -> Option<Self> {
                match identifier {
                    $($id => Some(Self::$name),)+
                    _ => None,
                }
            }

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $id,)+
                }
            }
        }
    };
}
crate::operations::operation_catalog!(registered_operations);

/// A product limit is fixed from the first send. A service declaration is
/// the number of hours its operator says the key will be recognised.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RepeatWindow {
    Product,
    Declared(u32),
}

pub(crate) const PRODUCT_REPEAT_HOURS: u32 = 1;

impl Operation {
    pub fn from_catalog_id(identifier: &str) -> Option<Self> {
        Self::parse(identifier)
    }

    pub fn descriptor(self) -> &'static crate::operations::OperationDescriptor {
        crate::operations::descriptor(self.as_str())
            .expect("Operation is constructed from the catalog")
    }

    /// Decide for every registered operation. Remembering a spent key alone
    /// does not allow an unattended repeat. Withdrawals have their own rule.
    pub(crate) fn repeat_window(self, declared_hours: Option<u32>) -> Option<RepeatWindow> {
        match self {
            Self::InvokeBregAction
            | Self::StartProposal
            | Self::SubmitProposal
            | Self::CancelProposal
            | Self::SubmitReviewRequest => Some(RepeatWindow::Product),
            Self::ExternalCommand | Self::InvokeServiceFunction => {
                declared_hours.map(RepeatWindow::Declared)
            }
            Self::ReadRecord
            | Self::ReadRecordV2
            | Self::ReadInForce
            | Self::LookupRecord
            | Self::ReadProposal
            | Self::SubmitMessage
            | Self::ReadScheduling
            | Self::ReadAvailability
            | Self::PreviewAvailability
            | Self::ReadAppointment
            | Self::CreateAppointment
            | Self::CreateHold
            | Self::ReleaseHold
            | Self::ConfirmHold
            | Self::RescheduleAppointment
            | Self::CancelAppointment
            | Self::ExternalGet
            | Self::EvaluateDecision
            | Self::CancelReviewRequest
            | Self::RequestCollection
            | Self::ReadCollection
            | Self::RecordReceipt
            | Self::RequestDisbursement
            | Self::ReadDisbursement
            | Self::RecordProviderConfirmation
            | Self::RequestEvidence => None,
        }
    }

    pub fn identity(self) -> crate::operations::OperationIdentity {
        self.descriptor().identity()
    }

    pub fn product(self) -> &'static str {
        self.descriptor().product
    }

    pub fn is_mutating(self) -> bool {
        self.descriptor().effect == crate::operations::EffectKind::Mutation
    }

    /// Only these operation versions accept a stated actor and party.
    pub(crate) fn permits_party(self) -> bool {
        matches!(
            self,
            Self::ReadRecord
                | Self::LookupRecord
                | Self::ReadInForce
                | Self::InvokeBregAction
                | Self::StartProposal
                | Self::SubmitProposal
                | Self::ReadProposal
                | Self::CancelProposal
        )
    }

    /// Calls that create or change a record, or whose effect is unknown. The
    /// check refuses an unresolved lookup routed straight to one of these.
    pub fn writes_records(self) -> bool {
        matches!(
            self,
            Self::InvokeBregAction
                | Self::StartProposal
                | Self::SubmitProposal
                | Self::ExternalCommand
                | Self::InvokeServiceFunction
                | Self::RequestCollection
                | Self::RecordReceipt
                | Self::RequestDisbursement
                | Self::RecordProviderConfirmation
        )
    }

    /// Commands whose product remembers a used key. The same command under the
    /// same key gives the first answer again and has no second effect.
    ///
    /// The other commands wait for a person while they are in doubt. A hold is
    /// released without a key. An evaluation or an Evidence request asks a
    /// second time. Only the provider of an outside command or a function
    /// knows what it does with a key. A second payout costs money. The
    /// withdrawal of a review has a rule of its own.
    pub fn keeps_spent_key(self) -> bool {
        matches!(
            self,
            Self::SubmitMessage
                | Self::CreateAppointment
                | Self::CreateHold
                | Self::ConfirmHold
                | Self::RescheduleAppointment
                | Self::CancelAppointment
                | Self::InvokeBregAction
                | Self::StartProposal
                | Self::SubmitProposal
                | Self::CancelProposal
                | Self::SubmitReviewRequest
                // Only because the Adapter accepts no real collection provider,
                // see `COLLECTION_SIMULATION_ONLY` there. Whoever admits one
                // decides here again.
                | Self::RequestCollection
                | Self::RecordReceipt
                | Self::RecordProviderConfirmation
        )
    }

    /// What the brake counts a call of this operation as.
    pub(crate) fn asks(self) -> Asks {
        if self.has_dispatch_risk() {
            Asks::Work
        } else {
            Asks::Read
        }
    }

    /// Calls whose bounded provider response becomes a step result only
    /// through the operation's pinned interpretation Transform.
    pub fn interprets_response(self) -> bool {
        matches!(self, Self::ExternalCommand | Self::InvokeServiceFunction)
    }

    /// Calls to a service outside of the products. Only their replies can be
    /// cut to the declared fields.
    pub(crate) fn hears_an_outside_reply(self) -> bool {
        self == Self::ExternalGet || self.interprets_response()
    }

    pub fn is_read(self) -> bool {
        self.descriptor().effect == crate::operations::EffectKind::Read
    }

    pub fn is_evaluation(self) -> bool {
        self.descriptor().effect == crate::operations::EffectKind::Evaluation
    }

    /// An authored failure edge is limited to operations whose successful
    /// completion itself changes no product state. Evaluations remain
    /// non-repeatable after possible dispatch, but a definite pre-dispatch
    /// availability failure may exhaust its retries and take that edge.
    pub fn permits_failure_route(self) -> bool {
        self.is_read() || (self.is_evaluation() && self != Self::RequestEvidence)
    }

    /// These calls can complete remotely before a local result is committed.
    pub fn has_dispatch_risk(self) -> bool {
        self.is_mutating() || self.is_evaluation()
    }

    pub fn can_retry_after_unknown(self) -> bool {
        self.recovery() != RecoverySemantics::HoldAfterDispatch
    }

    pub fn requires_key(self) -> bool {
        self.descriptor().key_requirement == crate::operations::KeyRequirement::Required
    }

    pub fn requires_preparation(self) -> bool {
        self.descriptor().requires_preparation
    }

    pub fn recovery(self) -> RecoverySemantics {
        self.descriptor().recovery
    }

    pub fn supports_read_receipt(self) -> bool {
        self.descriptor().read_receipt
    }

    /// The Proposal operations, which pin one BReg Proposal Action.
    pub fn takes_proposal_action(self) -> bool {
        matches!(
            self,
            Self::ReadProposal | Self::StartProposal | Self::SubmitProposal | Self::CancelProposal
        )
    }

    /// The Proposal operations that declare the host-owned `proposal`
    /// completion.
    pub fn follows_proposal(self) -> bool {
        matches!(
            self,
            Self::ReadProposal | Self::StartProposal | Self::SubmitProposal
        )
    }

    /// Payment operations whose accepted output fixes the authoritative
    /// collection read a named completion observes.
    pub fn follows_collection(self) -> bool {
        matches!(self, Self::RequestCollection | Self::ReadCollection)
    }

    /// Payment operations whose accepted output fixes the authoritative
    /// disbursement read a named completion observes.
    pub fn follows_disbursement(self) -> bool {
        matches!(self, Self::RequestDisbursement | Self::ReadDisbursement)
    }
}

impl Serialize for Operation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let identifier = String::deserialize(deserializer)?;
        Self::parse(&identifier)
            .ok_or_else(|| serde::de::Error::custom("operation is not registered"))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Operation {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Operation".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let identifiers: Vec<_> = crate::operations::descriptors()
            .iter()
            .map(|descriptor| descriptor.id)
            .collect();
        schemars::json_schema!({ "type": "string", "enum": identifiers })
    }
}

/// Read-only recovery cannot manufacture proof of a previous effect.
pub enum ReconciliationOutcome {
    /// The owning product matched the original key, request identity and caller.
    Confirmed(Value),
    /// Observation, refusal, missing evidence or outage cannot settle this command.
    Unresolved { code: String },
}

/// What a lookup of an original receipt found.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptCheckResult {
    /// The original receipt matched, and the step is settled.
    Confirmed,
    /// The service answered that it cannot match a receipt, or that it expired.
    NotConfirmed,
    /// The service has the request and does not know how it ended.
    StillUnknown,
    /// The lookup gave no usable answer.
    Unavailable,
}

impl ReceiptCheckResult {
    /// The value of the API.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::NotConfirmed => "not-confirmed",
            Self::StillUnknown => "still-unknown",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The answer of one receipt check. It never permits a retry: only the
/// recovery status of the run does.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptCheck {
    pub result: ReceiptCheckResult,
    /// The lookup is unavailable and stays so until somebody changes the
    /// deployment or the service.
    pub lasting: bool,
}

impl ReceiptCheck {
    /// No answer arrived in time.
    pub(crate) const UNANSWERED: Self = Self::new(ReceiptCheckResult::Unavailable, false);

    const fn new(result: ReceiptCheckResult, lasting: bool) -> Self {
        Self { result, lasting }
    }
}

impl ReconciliationOutcome {
    pub(crate) fn receipt_check(&self) -> ReceiptCheck {
        let Self::Unresolved { code } = self else {
            return ReceiptCheck::new(ReceiptCheckResult::Confirmed, false);
        };
        match code.as_str() {
            "receipt-unresolved" => ReceiptCheck::new(ReceiptCheckResult::NotConfirmed, false),
            "outcome-unknown" => ReceiptCheck::new(ReceiptCheckResult::StillUnknown, false),
            "observation-unavailable" => ReceiptCheck::UNANSWERED,
            // Every other code names a cause that a later lookup meets again.
            _ => ReceiptCheck::new(ReceiptCheckResult::Unavailable, true),
        }
    }
}

/// Prepared operation. Exact requests are persisted before dispatch.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallRequest {
    pub connection: String,
    pub operation: Operation,
    pub input: Value,
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_contract: Option<crate::breg_action::ActionContract>,
}

impl CallRequest {
    /// Compare the fresh authoritative read with the protected result, including
    /// its revision. A change followed by a reversal must still fail the check.
    pub(crate) async fn verify_record(
        &self,
        adapters: &dyn AdapterSet,
        record: &Value,
    ) -> Result<(), CallOutcome> {
        if !self.matches_record(record) {
            return Err(crate::adapters::refused("invalid-command"));
        }
        match adapters.call(self).await {
            CallOutcome::Success(value)
                if same_record(&record["data"], &value["data"])
                    && value["meta"] == record["meta"] =>
            {
                Ok(())
            }
            CallOutcome::Success(_) => Err(crate::adapters::refused("target-conditions-mismatch")),
            other => Err(other),
        }
    }

    /// The register's answer must identify the record from the frozen read.
    /// Two identical replies alone cannot establish which record was requested.
    pub(crate) fn matches_record(&self, value: &Value) -> bool {
        let id = &self.input["recordId"];
        id.as_str().is_some_and(|id| !id.is_empty())
            && id == &value["data"]["recordId"]
            && match self.operation {
                Operation::ReadRecord => true,
                Operation::ReadRecordV2 => id == &value["provenance"]["recordId"],
                _ => false,
            }
    }
}

/// Whether a fresh read shows the saved record. A field that the register added
/// since shows as a further `null` in `domainData`, which may also mean that the
/// profile does not see its value. An edit always moves `revisionId`, so such a
/// member hides none. Everything else is exact.
fn same_record(saved: &Value, fresh: &Value) -> bool {
    let (Some(saved), Some(fresh)) = (saved.as_object(), fresh.as_object()) else {
        return saved == fresh;
    };
    saved.len() == fresh.len()
        && saved.iter().all(|(name, value)| {
            match (name.as_str(), value.as_object(), fresh.get(name)) {
                ("domainData", Some(fields), Some(Value::Object(shown))) => {
                    fields
                        .iter()
                        .all(|(field, value)| shown.get(field) == Some(value))
                        && shown
                            .iter()
                            .all(|(field, value)| value.is_null() || fields.contains_key(field))
                }
                (_, _, shown) => shown == Some(value),
            }
        })
}

/// The change of the register that a call of an Action goes on over. BReg
/// lists the earlier revisions, but records nothing about such a call.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterChange {
    /// The Action revision in the package of the run.
    pub reviewed_action_revision: String,
    pub current_action_revision: String,
    /// The register that the command was prepared under.
    pub prepared_registry_revision: String,
    pub current_registry_revision: String,
}

/// The pinned caller for one lease. Only a party call receives the admitted
/// subject and party. These facts never form part of the frozen request.
#[derive(Clone, Copy)]
pub enum AttemptCaller<'a> {
    Service,
    Party {
        party: uuid::Uuid,
        subject: &'a str,
        run_id: uuid::Uuid,
        step: &'a str,
        number: i16,
    },
}

/// Metadata of one dispatch of a frozen service function request.
pub struct FunctionAttempt<'a> {
    pub run_id: uuid::Uuid,
    pub step: &'a str,
    pub number: i16,
    pub deadline: tokio::time::Instant,
}

/// One call that only has to go. What a command needs first, such as an
/// address, a sign-in or a check of the register, is done and stays inside. It
/// lives for one attempt, goes once and is never saved.
pub struct ReadyCall<'a> {
    operation: Operation,
    time: Duration,
    caller: Option<[u8; 32]>,
    register_change: Option<RegisterChange>,
    call: Pin<Box<dyn Future<Output = CallOutcome> + Send + 'a>>,
}

impl<'a> ReadyCall<'a> {
    /// `time` is how long the call may take once it goes.
    pub fn new(
        operation: Operation,
        time: Duration,
        call: impl Future<Output = CallOutcome> + Send + 'a,
    ) -> Self {
        Self {
            operation,
            time,
            caller: None,
            register_change: None,
            call: Box::pin(call),
        }
    }

    /// Say who signed in for this call: `BearerToken::caller_digest` of its
    /// token.
    #[must_use]
    pub fn signed_in_as(self, caller: Option<[u8; 32]>) -> Self {
        Self { caller, ..self }
    }

    /// Say over which change of the register this call goes on.
    #[must_use]
    pub fn over(self, register_change: Option<RegisterChange>) -> Self {
        Self {
            register_change,
            ..self
        }
    }

    /// Take the change of the register to write it to the audit journal. The
    /// call does not go while the change is still here.
    pub fn take_register_change(&mut self) -> Option<RegisterChange> {
        self.register_change.take()
    }

    /// What the mark of this call saves and compares.
    pub(crate) fn sending(&self) -> Sending {
        Sending {
            operation: self.operation,
            caller: self.caller,
        }
    }

    pub fn time(&self) -> Duration {
        self.time
    }

    /// Send under the permit of this attempt. A permit of another attempt, or
    /// one without the mark that a command needs, sends nothing.
    pub async fn send(self, permit: CallPermit<'_>, attempt: Fence<'_>) -> CallOutcome {
        if !permit.allows(attempt, self.operation.has_dispatch_risk()) {
            return crate::adapters::refused("protected-state-invalid");
        }
        self.go().await
    }

    /// Send without a permit. Only for a caller that keeps a record of its own
    /// before it sends, as a notice does.
    pub async fn go(self) -> CallOutcome {
        if self.register_change.is_some() {
            return crate::adapters::refused("prepared-command-mismatch");
        }
        self.call.await
    }
}

/// One package-declared business refusal from a validated product response.
///
/// The code is deliberately absent from `Debug`; callers must opt in to reading
/// or serializing it for an authored refusal branch.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DeclaredRefusal {
    #[cfg_attr(
        feature = "schema",
        schemars(
            length(min = 1, max = 128),
            regex(pattern = r"^[^\u0000-\u001F\u007F-\u009F]+$")
        )
    )]
    refusal_code: String,
}

impl DeclaredRefusal {
    /// Retain only the same bounded code shape the maintained product client
    /// accepts from its wire contract.
    #[must_use]
    pub fn new(refusal_code: &str) -> Option<Self> {
        (!refusal_code.is_empty()
            && refusal_code.chars().count() <= 128
            && !refusal_code.chars().any(char::is_control))
        .then(|| Self {
            refusal_code: refusal_code.to_owned(),
        })
    }

    #[must_use]
    pub fn refusal_code(&self) -> &str {
        self.refusal_code.as_str()
    }
}

impl std::fmt::Debug for DeclaredRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DeclaredRefusal(<undisclosed>)")
    }
}

/// A definite failure of the submit transition after BReg accepted the draft.
/// An unknown transition keeps the ordinary uncertain outcome.
pub enum SubmitFailure {
    Refused {
        code: String,
    },
    DeclaredRefusal(DeclaredRefusal),
    Retryable {
        code: String,
        retry_after: Option<Duration>,
    },
}

/// Bounded categories. Never carry a remote error body or credential here.
pub enum CallOutcome {
    Success(Value),
    /// The adapter knows this attempt did not execute remotely. For evaluation,
    /// a possibly dispatched request must return Uncertain instead.
    Retryable {
        code: String,
        /// The product's own pause before another attempt, from a bounded
        /// `Retry-After` its client reported. The retry waits at least this
        /// long, up to the longest automatic retry delay.
        retry_after: Option<Duration>,
    },
    /// The receiver answered busy after the request may have reached it, so
    /// the effect is unknown. The same keyed command is sent again
    /// automatically on the ordinary retry schedule, waiting at least
    /// `retry_after` when present, and the step stays uncertain until a later
    /// attempt settles it. Only an operation with same-command recovery may
    /// return this; any other operation is held before its next send.
    UncertainRetryable {
        code: String,
        retry_after: Option<Duration>,
    },
    Refused {
        code: String,
    },
    /// A validated business refusal explicitly declared by the called product.
    /// This distinct class is eligible for an authored branch at execution time.
    DeclaredRefusal(DeclaredRefusal),
    SubmitFailed(SubmitFailure),
    Uncertain {
        code: String,
    },
    ReceiptExpired,
    /// Two records were in force for one subject on one date. The run is held
    /// for a person, and inspection names the records and the date.
    InForceAmbiguous(HoldDetail),
}

/// Why a step is held, as inspection shows it. Record identifiers are opaque
/// and grant nothing; the store keeps this sealed at rest.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HoldDetail {
    /// The calendar date the read asked about.
    pub date: String,
    /// The records found in force on that date.
    pub record_ids: Vec<String>,
}

#[cfg(test)]
mod declared_refusal_tests {
    use super::DeclaredRefusal;
    use serde_json::json;

    #[test]
    fn declared_refusal_is_bounded_serializable_and_redacted() {
        let refusal = DeclaredRefusal::new("eligibility-not-met").unwrap();
        assert_eq!(refusal.refusal_code(), "eligibility-not-met");
        assert_eq!(
            serde_json::to_value(&refusal).unwrap(),
            json!({"refusalCode":"eligibility-not-met"})
        );
        assert_eq!(format!("{refusal:?}"), "DeclaredRefusal(<undisclosed>)");
        assert!(DeclaredRefusal::new("").is_none());
        assert!(DeclaredRefusal::new("line\nbreak").is_none());
        assert!(DeclaredRefusal::new(&"x".repeat(129)).is_none());
        assert!(DeclaredRefusal::new(&"é".repeat(128)).is_some());
    }

    #[test]
    fn hold_detail_uses_record_ids_and_refuses_legacy_record_identifiers() {
        let decoded: super::HoldDetail = serde_json::from_value(json!({
            "date": "2026-06-05",
            "recordIds": ["r1", "r2"]
        }))
        .expect("recordIds must decode");
        assert_eq!(decoded.date, "2026-06-05");
        assert!(
            serde_json::from_value::<super::HoldDetail>(json!({
                "date": "2026-06-05",
                "recordIdentifiers": ["r1", "r2"]
            }))
            .is_err(),
            "legacy recordIdentifiers spelling must be refused"
        );
    }
}

/// Authenticated observation of one retained accepted call. An observation
/// never dispatches a mutation or reconciles an unknown command.
pub enum CompletionObservation {
    Settled(Value),
    Pending {
        retry_after: Option<Duration>,
    },
    Retryable {
        code: String,
        retry_after: Option<Duration>,
    },
    /// Missing, stale, concealed or invalid evidence needs inspection. It is
    /// neither a business result nor proof that an effect did not happen.
    Hold {
        code: String,
    },
    /// A read of a followed BReg Proposal: what the Proposal showed, kept on
    /// the wait, and what that read means for the wait.
    Followed {
        proposal: ProposalObservation,
        read: Box<CompletionObservation>,
    },
}

/// The bounded, value-free facts one read of a followed Proposal showed.
/// It names no person and carries no Proposal input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalObservation {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<String>,
    pub submission_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_refusal: Option<String>,
}

impl CompletionObservation {
    pub(crate) fn from_failure(outcome: CallOutcome) -> Self {
        match outcome {
            CallOutcome::Retryable { code, retry_after } => Self::Retryable { code, retry_after },
            CallOutcome::Refused { code } | CallOutcome::Uncertain { code } => Self::Hold { code },
            _ => Self::Hold {
                code: "invalid-response".into(),
            },
        }
    }
}

#[async_trait]
pub trait AdapterSet: Send + Sync {
    /// Read the original immediate Action receipt using the sealed preparation.
    /// Never invoke the action to discover whether it was applied.
    async fn reviewed_action_receipt(
        &self,
        _request: &CallRequest,
        _prepared: &[u8],
    ) -> ReconciliationOutcome {
        ReconciliationOutcome::Unresolved {
            code: "reconciliation-unavailable".into(),
        }
    }

    /// Recheck the office's current grant before a continuation dispatch.
    fn late_decision_grant(
        &self,
        _workflow: &str,
        _policy: &str,
        _profile: &str,
        _revision: &str,
    ) -> Option<String> {
        None
    }

    /// Prepare a conditional action with exactly one reviewed target.
    async fn prepare_reviewed_action(
        &self,
        _request: &CallRequest,
        _target: &str,
        _record_type: &str,
    ) -> Result<Option<Vec<u8>>, CallOutcome> {
        Err(crate::adapters::refused("operation-unbound"))
    }

    /// Ephemeral read by the owning service. This is deliberately outside
    /// the operation catalog, so no workflow step can retain the page URL.
    async fn collection_checkout(
        &self,
        _connection: &str,
        _accepted: &registry_payment_client::CollectionAccepted,
        _origin: &url::Url,
        _trace: Option<&registry_platform_httpsec::TraceContext>,
    ) -> crate::Result<registry_payment_client::CollectionCheckout> {
        Err(crate::CoordinatorError::new(
            "status-unavailable",
            "payment checkout is unavailable",
        ))
    }

    /// Only the native client can supply a verified Evidence result.
    fn evidence(&self, _connection: &str) -> Option<&crate::evidence::EvidenceConnection> {
        None
    }

    /// Covers semantic principal, destination, scopes and request interpretation.
    /// Secret bytes and routine credential renewal are not command identity.
    fn binding_digest(&self) -> &str;

    fn binding_digest_for(&self, _workflow: &crate::definition::Workflow) -> String {
        self.binding_digest().to_owned()
    }

    /// The same digest from the connections alone, by name and interface, for a
    /// run whose definition cannot be read.
    fn binding_digest_of(
        &self,
        _connections: &std::collections::BTreeMap<String, String>,
    ) -> String {
        self.binding_digest().to_owned()
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome;

    /// Prepare inert exact-request evidence before dispatch. Preparation may
    /// perform bounded authority reads, but must never dispatch a mutation or
    /// a model evaluation.
    /// The host checks authority/deadlines and persists these bytes before send.
    async fn prepare(&self, _request: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(None)
    }

    /// The pinned step supplies the caller separately from the frozen command.
    async fn prepare_as(
        &self,
        request: &CallRequest,
        caller: AttemptCaller<'_>,
    ) -> Result<Option<Vec<u8>>, CallOutcome> {
        match caller {
            AttemptCaller::Service => self.prepare(request).await,
            AttemptCaller::Party { .. } => Err(crate::adapters::refused("operation-unbound")),
        }
    }

    /// Execute with the original protected preparation. Operations requiring
    /// prepared evidence override this method and validate it before sending.
    async fn call_prepared(&self, request: &CallRequest, _prepared: Option<&[u8]>) -> CallOutcome {
        self.call(request).await
    }

    /// Execute one dispatch attempt. `final_attempt` is true when no automatic
    /// retry can follow this attempt, so an operation that reports a busy
    /// receiver as retryable may deliver its answer instead. Operations that
    /// do not distinguish the final attempt delegate to `call_prepared`.
    async fn call_attempt(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        _final_attempt: bool,
    ) -> CallOutcome {
        self.call_prepared(request, prepared).await
    }

    /// Use the same pinned caller for first dispatch and same-command recovery.
    async fn call_attempt_as(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'_>,
    ) -> CallOutcome {
        match caller {
            AttemptCaller::Service => self.call_attempt(request, prepared, final_attempt).await,
            AttemptCaller::Party { .. } => crate::adapters::refused("operation-unbound"),
        }
    }

    /// Do what a call needs before it may be marked as sent. The error is the
    /// outcome of an attempt that sends nothing.
    ///
    /// An adapter that signs in or reads anything for a command does it here.
    /// Without an implementation of its own all of that happens in the send,
    /// after the mark.
    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        Ok(ReadyCall::new(
            request.operation,
            Duration::ZERO,
            self.call_attempt_as(request, prepared, final_attempt, caller),
        ))
    }

    /// The same for a function, with the worker's current lease metadata.
    async fn ready_function<'a>(
        &'a self,
        request: &'a CallRequest,
        attempt: &'a FunctionAttempt<'a>,
        final_attempt: bool,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        Ok(ReadyCall::new(
            request.operation,
            Duration::ZERO,
            self.call_function_attempt(request, attempt, final_attempt),
        ))
    }

    /// Read what the service now reports about one receipt it issued for an
    /// accepted function call. This never sends the call again.
    async fn read_function_receipt(
        &self,
        _request: &CallRequest,
        _attempt: &FunctionAttempt<'_>,
        _receipt: &[(&str, &str)],
    ) -> CallOutcome {
        CallOutcome::Refused {
            code: "operation-unbound".into(),
        }
    }

    /// Dispatch a function with the worker's current lease metadata.
    async fn call_function_attempt(
        &self,
        request: &CallRequest,
        _attempt: &FunctionAttempt<'_>,
        final_attempt: bool,
    ) -> CallOutcome {
        self.call_attempt(request, None, final_attempt).await
    }

    /// The same for a call to an outside service whose author keeps only
    /// declared fields: a read, each check of a wait, a command or, with its
    /// `attempt`, a function. `declared` comes from the sealed definition and is
    /// no part of the request, which is stored. An adapter that cannot cut a
    /// reply refuses here, so nothing is kept whole by accident.
    async fn ready_kept<'a>(
        &'a self,
        _request: &'a CallRequest,
        _declared: &'a Arc<Value>,
        _attempt: Option<&'a FunctionAttempt<'a>>,
        _final_attempt: bool,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        Err(crate::adapters::refused("operation-unbound"))
    }

    /// Any `accepted` receipt comes from protected durable state, never operator
    /// text. HTTP adapters look up the exact original command regardless of it.
    /// This method performs reads only, and cannot authorize a new command.
    async fn reconcile(
        &self,
        _request: &CallRequest,
        _accepted: Option<&Value>,
    ) -> ReconciliationOutcome {
        ReconciliationOutcome::Unresolved {
            code: "reconciliation-unavailable".into(),
        }
    }

    /// Observe a named completion of the exact accepted call. Both arguments
    /// are protected durable values. The host interprets bounded external
    /// reads using the immutable Workflow Transform, never an adapter script.
    async fn observe_completion(
        &self,
        _request: &CallRequest,
        _accepted: &Value,
        _completion: &crate::definition::CompletionDefinition,
    ) -> CompletionObservation {
        CompletionObservation::Hold {
            code: "operation-unbound".into(),
        }
    }

    /// Observe as the followed call's caller under the wait's own lease.
    async fn observe_completion_as(
        &self,
        request: &CallRequest,
        accepted: &Value,
        completion: &crate::definition::CompletionDefinition,
        caller: AttemptCaller<'_>,
    ) -> CompletionObservation {
        match caller {
            AttemptCaller::Service => self.observe_completion(request, accepted, completion).await,
            AttemptCaller::Party { .. } => CompletionObservation::Hold {
                code: "operation-unbound".into(),
            },
        }
    }

    fn observation_interval(
        &self,
        _connection: &str,
        completion: &crate::definition::CompletionDefinition,
    ) -> u32 {
        match completion.kind {
            crate::definition::CompletionKind::BoundedPoll {
                interval_seconds, ..
            } => interval_seconds,
            _ => crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
        }
    }

    /// Minimum spacing enforced even when authenticated signals arrive. The
    /// aggregate ceiling derives from this spacing, not the fallback poll time.
    fn minimum_observation_interval(
        &self,
        connection: &str,
        completion: &crate::definition::CompletionDefinition,
    ) -> u32 {
        if matches!(
            completion.kind,
            crate::definition::CompletionKind::CaseworkResult {}
                | crate::definition::CompletionKind::BregProposal {}
                | crate::definition::CompletionKind::PaymentCollection {}
                | crate::definition::CompletionKind::PaymentDisbursement {}
        ) {
            crate::store::WAIT_READ_SPACING_SECONDS
        } else {
            self.observation_interval(connection, completion)
        }
    }

    /// Keys for the event trigger named by its workflow and trigger path.
    fn event_keys(
        &self,
        _workflow: &str,
        _trigger: &str,
    ) -> Option<&registry_platform_crypto::delivery_signature::DeliveryKeys> {
        None
    }

    /// The connection and completion keys selected by its recipient binding.
    fn review_completion(
        &self,
        _recipient: &str,
    ) -> Option<(
        &str,
        &registry_platform_crypto::delivery_signature::DeliveryKeys,
    )> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn party_calls_are_limited_to_the_reviewed_versions() {
        let allowed = [
            "breg.read-record/v1",
            "breg.lookup-record/v1",
            "breg.read-in-force/v1",
            "breg.invoke-action/v1",
            "breg.start-proposal/v1",
            "breg.submit-proposal/v1",
            "breg.read-proposal/v1",
            "breg.cancel-proposal/v1",
        ];
        for descriptor in crate::operations::descriptors() {
            let operation = Operation::parse(descriptor.id).unwrap();
            assert_eq!(
                operation.permits_party(),
                allowed.contains(&descriptor.id),
                "{}",
                descriptor.id
            );
        }
    }

    #[test]
    fn a_further_null_field_is_the_same_record_and_nothing_else_is() {
        use serde_json::json;
        let saved = json!({"recordId": "a", "revisionId": "3",
            "domainData": {"status": "open", "address": {"town": "North"}, "note": null}});
        let with = |pointer: &str, name: &str, value: Value| {
            let mut fresh = saved.clone();
            fresh.pointer_mut(pointer).unwrap()[name] = value;
            fresh
        };
        assert!(same_record(&saved, &saved));
        assert!(same_record(
            &saved,
            &with("/domainData", "added", Value::Null)
        ));
        for (name, fresh) in [
            ("a filled field", with("/domainData", "added", json!("x"))),
            (
                "a changed value",
                with("/domainData", "status", json!("closed")),
            ),
            (
                "an emptied value",
                with("/domainData", "status", Value::Null),
            ),
            (
                "a filled empty field",
                with("/domainData", "note", json!("x")),
            ),
            (
                "a structured value",
                with("/domainData/address", "added", Value::Null),
            ),
            ("another revision", with("", "revisionId", json!("4"))),
            ("a member of the record", with("", "added", Value::Null)),
        ] {
            assert!(!same_record(&saved, &fresh), "{name}");
        }
        let mut fewer = saved.clone();
        fewer["domainData"].as_object_mut().unwrap().remove("note");
        assert!(!same_record(&saved, &fewer), "a field that is gone");
    }

    struct Calls(AtomicUsize);

    #[async_trait]
    impl AdapterSet for Calls {
        fn binding_digest(&self) -> &str {
            "fixture-binding"
        }

        async fn call(&self, _: &CallRequest) -> CallOutcome {
            self.0.fetch_add(1, Ordering::SeqCst);
            CallOutcome::Success(Value::Null)
        }

        async fn observe_completion(
            &self,
            _: &CallRequest,
            _: &Value,
            _: &crate::definition::CompletionDefinition,
        ) -> CompletionObservation {
            self.0.fetch_add(1, Ordering::SeqCst);
            CompletionObservation::Pending { retry_after: None }
        }
    }

    #[tokio::test]
    async fn default_observation_delegates_only_for_the_service() {
        let adapters = Calls(AtomicUsize::new(0));
        let request = CallRequest {
            connection: "registry".into(),
            operation: Operation::StartProposal,
            input: Value::Null,
            idempotency_key: Some("fixture-key".into()),
            operation_contract: None,
        };
        let completion = crate::definition::CompletionDefinition {
            kind: crate::definition::CompletionKind::BregProposal {},
            output: Value::Null,
            revision: "fixture".into(),
        };
        let accepted = serde_json::json!({"proposalId": uuid::Uuid::from_u128(3)});
        let party = AttemptCaller::Party {
            party: uuid::Uuid::from_u128(1),
            subject: "verified-subject",
            run_id: uuid::Uuid::from_u128(2),
            step: "wait-for-decision",
            number: 2,
        };
        assert!(matches!(
            adapters
                .observe_completion_as(&request, &accepted, &completion, party)
                .await,
            CompletionObservation::Hold { code } if code == "operation-unbound"
        ));
        assert_eq!(adapters.0.load(Ordering::SeqCst), 0);
        assert!(matches!(
            adapters
                .observe_completion_as(&request, &accepted, &completion, AttemptCaller::Service)
                .await,
            CompletionObservation::Pending { retry_after: None }
        ));
        assert_eq!(adapters.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn default_preparation_is_inert_and_execution_delegates() {
        let adapters = Calls(AtomicUsize::new(0));
        let request = CallRequest {
            connection: "notices".into(),
            operation: Operation::SubmitMessage,
            input: Value::Null,
            idempotency_key: Some("fixture-key".into()),
            operation_contract: None,
        };
        let Ok(prepared) = adapters.prepare(&request).await else {
            panic!("default preparation must accept an existing adapter")
        };
        assert!(prepared.is_none());
        assert_eq!(adapters.0.load(Ordering::SeqCst), 0);
        assert!(matches!(
            adapters.call_prepared(&request, None).await,
            CallOutcome::Success(Value::Null)
        ));
        assert_eq!(adapters.0.load(Ordering::SeqCst), 1);
        for final_attempt in [false, true] {
            assert!(matches!(
                adapters.call_attempt(&request, None, final_attempt).await,
                CallOutcome::Success(Value::Null)
            ));
        }
        assert_eq!(adapters.0.load(Ordering::SeqCst), 3);
        assert!(matches!(
            adapters.prepare_as(&request, AttemptCaller::Service).await,
            Ok(None)
        ));
        assert!(matches!(
            adapters
                .call_attempt_as(&request, None, false, AttemptCaller::Service)
                .await,
            CallOutcome::Success(Value::Null)
        ));
        let party = AttemptCaller::Party {
            party: uuid::Uuid::from_u128(1),
            subject: "verified-subject",
            run_id: uuid::Uuid::from_u128(2),
            step: "file-change",
            number: 1,
        };
        assert!(matches!(
            adapters.prepare_as(&request, party).await,
            Err(CallOutcome::Refused { code }) if code == "operation-unbound"
        ));
        assert!(matches!(
            adapters.call_attempt_as(&request, None, false, party).await,
            CallOutcome::Refused { code } if code == "operation-unbound"
        ));
        assert_eq!(adapters.0.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn a_receipt_check_has_four_answers_and_says_when_asking_again_cannot_help() {
        use serde_json::json;
        let check = |code: &str| {
            serde_json::to_value(
                ReconciliationOutcome::Unresolved { code: code.into() }.receipt_check(),
            )
            .unwrap()
        };
        let answer = |result: &str, lasting: bool| json!({"result":result,"lasting":lasting});
        assert_eq!(
            serde_json::to_value(ReconciliationOutcome::Confirmed(json!({})).receipt_check())
                .unwrap(),
            answer("confirmed", false)
        );
        assert_eq!(check("receipt-unresolved"), answer("not-confirmed", false));
        assert_eq!(check("outcome-unknown"), answer("still-unknown", false));
        assert_eq!(
            check("observation-unavailable"),
            answer("unavailable", false)
        );
        assert_eq!(
            serde_json::to_value(ReceiptCheck::UNANSWERED).unwrap(),
            answer("unavailable", false)
        );
        for lasting in [
            "invalid-command",
            "operation-unbound",
            "observation-unbound",
            "observation-refused",
            "invalid-observation",
            "reconciliation-unavailable",
        ] {
            assert_eq!(check(lasting), answer("unavailable", true), "{lasting}");
        }
    }
}
