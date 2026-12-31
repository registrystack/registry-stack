// SPDX-License-Identifier: Apache-2.0

//! A notice keeps one key. Reconciliation recovers a missing receipt for the
//! same request, then observes the owner's message by ID. Only the owner's own
//! answer that it holds no receipt, or that the sender should wait, permits the
//! same request again under the same key. A timeout or an unclear answer never does.
//!
//! A grant applies only to its original recipient and content version.
//! Approval of a selector does not confer access on another reader sharing
//! that phone. Always recheck access independently of the SMS report.
use chrono::{DateTime, Utc};
use registry_notifications_client::{
    BearerToken, Channel, MessageDispatch, MessageLinks, MessageReceipt, MessageReport,
    MessageSettlement, MessageStatus, NotificationsClient, NotificationsClientConfig,
    NotificationsClientError, ProblemCode, SubmitMessageRequest, TemplateReference, TransportKind,
};
use registry_platform_yaml::{ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    delivery::{identifier, instant, local, valid_id, Application, Approval, Refusal, ResultKind},
    digest,
    documents::{unwritten, Grant, Store},
    Effect, Failure, Mode,
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Evidence {
    Accepted,
    Delivered,
}

impl Evidence {
    /// Validate the owner's report before considering the independent
    /// access check. A revoked grant cannot excuse contradictory evidence.
    fn progress(
        self,
        status: MessageStatus,
        dispatch: MessageDispatch,
        report: MessageReport,
        timestamp: bool,
    ) -> Result<Progress, Failure> {
        if status == MessageStatus::Delivered || report == MessageReport::Delivered {
            return match (status, dispatch, report, timestamp) {
                (
                    MessageStatus::Delivered,
                    MessageDispatch::Submitted,
                    MessageReport::Delivered,
                    true,
                ) => Ok(Progress::Confirmed),
                _ => Err(Failure::InvalidEvidence),
            };
        }
        if self == Self::Accepted {
            return Ok(Progress::Confirmed);
        }
        if report == MessageReport::Unavailable {
            return Err(Failure::InvalidEvidence);
        }
        Ok(match status {
            MessageStatus::Queued | MessageStatus::Sending | MessageStatus::Submitted => {
                Progress::Waiting
            }
            _ => Progress::Unresolved,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Transport {
    Email,
    Smtp,
    Sms,
    SmsReports,
}

/// An installer-supplied template. An author cannot change the sender or
/// turn a submission-only channel into a delivery-confirming channel.
#[derive(Serialize)]
pub struct Template {
    sender: LocalId,
    template: TemplateReference,
    locale: ExternalId,
    kind: ResultKind,
    transport: Transport,
    evidence: Evidence,
    /// Already part of each request, which every digest covers.
    #[serde(skip)]
    fixed_recipient: bool,
}

impl Template {
    pub fn new(
        sender: &str,
        id: &str,
        version: &str,
        locale: &str,
        kind: ResultKind,
        transport: Transport,
        evidence: Evidence,
    ) -> Result<Self, Failure> {
        if evidence == Evidence::Delivered && transport != Transport::SmsReports {
            return Err(Failure::Unavailable);
        }
        Ok(Self {
            sender: local(sender)?,
            template: TemplateReference {
                id: local(id)?.to_string(),
                version: identifier(version)?.to_string(),
            },
            locale: identifier(locale)?,
            kind,
            transport,
            evidence,
            fixed_recipient: false,
        })
    }

    /// The author of the flow wrote the address into the step. The limit that
    /// Notifications keeps for one address does not count these messages.
    pub fn to_fixed_recipient(self) -> Self {
        Self {
            fixed_recipient: true,
            ..self
        }
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// Project only explicitly approved fields. A document-dependent
    /// message must already be bound to the exact grant and recipient.
    pub fn message<'a>(
        &self,
        effect: Effect<'_>,
        subject: &str,
        contact: &registry_notifications_client::Recipient,
        data: Value,
        grant: Option<&'a Grant>,
    ) -> Result<Notice<'a>, Failure> {
        crate::delivery::binding_digest(subject)?;
        match (&self.kind, grant) {
            (ResultKind::Independent, None) => (),
            (ResultKind::Ready, Some(g)) if g.valid_binding() => (),
            _ => return Err(Failure::Binding),
        }
        let object = data.as_object().ok_or(Failure::Binding)?;
        if object.len() > 128 || object.values().any(|v| v.is_null() || v.is_object()) {
            return Err(Failure::Binding);
        }
        self.project(effect, contact, subject, grant, data)
    }

    pub fn refusal(
        &self,
        effect: Effect<'_>,
        refusal: &Refusal,
    ) -> Result<Notice<'static>, Failure> {
        if self.kind != ResultKind::Refusal {
            return Err(Failure::Binding);
        }
        self.prepare(
            effect,
            &refusal.application,
            &refusal.identity,
            None,
            json!({"publicReason":refusal.reason}),
        )
    }

    /// `reader` is the Document Store credential that the grant was issued with.
    pub fn ready<'a>(
        &self,
        effect: Effect<'_>,
        approval: &Approval,
        grant: &'a Grant,
        reader: &BearerToken,
    ) -> Result<Notice<'a>, Failure> {
        if self.kind != ResultKind::Ready || !grant.matches(approval, reader) {
            return Err(Failure::Binding);
        }
        self.prepare(
            effect,
            &approval.application,
            &approval.identity,
            Some(grant),
            json!({"document":grant.document()}),
        )
    }

    fn prepare<'a>(
        &self,
        effect: Effect<'_>,
        application: &Application,
        subject: &str,
        grant: Option<&'a Grant>,
        data: Value,
    ) -> Result<Notice<'a>, Failure> {
        application.check(effect)?;
        self.project(
            effect,
            &application.target.selected()?.contact,
            subject,
            grant,
            data,
        )
    }

    fn project<'a>(
        &self,
        effect: Effect<'_>,
        contact: &registry_notifications_client::Recipient,
        subject: &str,
        grant: Option<&'a Grant>,
        data: Value,
    ) -> Result<Notice<'a>, Failure> {
        let channel = if matches!(self.transport, Transport::Smtp | Transport::Email) {
            Channel::Email
        } else {
            Channel::Sms
        };
        if channel != contact.channel() {
            return Err(Failure::Binding);
        }
        let key = effect.key("message")?;
        let request = SubmitMessageRequest {
            sender_profile: self.sender.to_string(),
            to: contact.clone(),
            template: Some(self.template.clone()),
            locale: Some(self.locale.to_string()),
            data: Some(data),
            content: None,
            not_before: None,
            expires_at: grant.map(|g| g.receipt.expires_at.clone()),
            correlation_id: Some(key.clone()),
            fixed_recipient: self.fixed_recipient,
        };
        request
            .content()
            .map_err(|_invalid_notice_content| Failure::Binding)?;
        let binding = digest(&(&key, &request, subject, self, grant))?;
        Ok(Notice {
            key,
            binding,
            request,
            grant,
            evidence: self.evidence,
            destination: identifier(effect.destination)?,
        })
    }
}

pub struct Notice<'a> {
    key: String,
    binding: String,
    destination: ExternalId,
    request: SubmitMessageRequest,
    grant: Option<&'a Grant>,
    evidence: Evidence,
}

impl Notice<'_> {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn digest(&self) -> &str {
        &self.binding
    }
    pub fn request(&self) -> &SubmitMessageRequest {
        &self.request
    }
    /// For private reconciliation only. Notifications receives the document
    /// reference, never the grant ID.
    pub fn grant_id(&self) -> Option<&str> {
        self.grant.map(Grant::id)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    binding: String,
    receipt: MessageReceipt,
}

impl Accepted {
    // The status view masks the address. Recheck the original request
    // binding, including its recipient, before using a journalled ID.
    fn validate(&self, notice: &Notice<'_>) -> Result<(), Failure> {
        if self.binding != notice.binding {
            return Err(Failure::Binding);
        }
        if !valid_id(self.id())
            || self.receipt.links != MessageLinks::for_message(self.id())
            || self.status() != MessageStatus::Queued
        {
            return Err(Failure::InvalidEvidence);
        }
        Ok(())
    }

    pub fn id(&self) -> &str {
        &self.receipt.id
    }
    pub fn status(&self) -> MessageStatus {
        self.receipt.status
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Waiting,
    Confirmed,
    /// Retain the observed status and require an authorised remedy.
    InactiveGrant,
    Unresolved,
}

pub struct Observation {
    pub status: MessageStatus,
    pub dispatch: MessageDispatch,
    pub report: MessageReport,
    pub progress: Progress,
    pub accepted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub reported_at: Option<DateTime<Utc>>,
}

pub struct Sender {
    destination: ExternalId,
    client: NotificationsClient,
}

impl Sender {
    pub fn new(destination: &str, config: NotificationsClientConfig) -> Result<Self, Failure> {
        let client = NotificationsClient::new(config.with_maximum_mutation_retries(0))
            .map_err(|_notifications_client_unavailable| Failure::Unavailable)?;
        Ok(Self {
            destination: identifier(destination)?,
            client,
        })
    }

    /// Access uses the Document Store credential only. Notifications receives
    /// its own bearer and the permitted phone/email and template data.
    pub async fn exchange(
        &self,
        notice: &Notice<'_>,
        token: &BearerToken,
        mode: Mode,
        access: Option<(&Store, &BearerToken)>,
    ) -> Result<Accepted, Failure> {
        if self.destination != notice.destination {
            return Err(Failure::Binding);
        }
        let answer = match mode {
            // The owner takes one request per key: it answers a repeat with
            // the first receipt, and refuses an expired, changed or closed key.
            Mode::First | Mode::Repeat => {
                if let Some(grant) = notice.grant {
                    let (store, authority) = access.ok_or(Failure::Denied)?;
                    store
                        .check_access(grant, authority)
                        .await
                        .map_err(unwritten)?;
                }
                self.client
                    .submit(token, notice.key(), notice.request())
                    .await
                    .map_err(submission_failure)
            }
            Mode::Lookup => self
                .client
                .message_receipt(token, notice.key(), notice.request())
                .await
                .map_err(lookup_failure),
        };
        Self::accepted(notice, answer?.value)
    }

    /// Close the original sender's exact key without sending or cancelling.
    /// Only confirmed permanent prevention returns `None`.
    pub async fn settle(
        &self,
        notice: &Notice<'_>,
        token: &BearerToken,
    ) -> Result<Option<Accepted>, Failure> {
        if self.destination != notice.destination {
            return Err(Failure::Binding);
        }
        let answer = self
            .client
            .settle_message(token, notice.key(), notice.request())
            .await
            .map_err(failure)?;
        match answer.value {
            MessageSettlement::Accepted { receipt, .. } => {
                Self::accepted(notice, receipt).map(Some)
            }
            MessageSettlement::Prevented { .. } => Ok(None),
        }
    }

    fn accepted(notice: &Notice<'_>, receipt: MessageReceipt) -> Result<Accepted, Failure> {
        let accepted = Accepted {
            binding: notice.binding.clone(),
            receipt,
        };
        accepted.validate(notice)?;
        Ok(accepted)
    }

    /// Always preserve the owner's latest status independently of an
    /// expired or withdrawn grant. A delayed result cannot restore access.
    pub async fn observe(
        &self,
        notice: &Notice<'_>,
        accepted: &Accepted,
        token: &BearerToken,
        access: Option<(&Store, &BearerToken)>,
    ) -> Result<Observation, Failure> {
        if self.destination != notice.destination {
            return Err(Failure::Binding);
        }
        accepted.validate(notice)?;
        let view = self
            .client
            .message(token, accepted.id())
            .await
            .map_err(failure)?
            .value;
        let request = notice.request();
        let accepted_at = instant(&view.accepted_at)?;
        let expires_at = instant(&view.expires_at)?;
        let reported_at = view.reported_at.as_deref().map(instant).transpose()?;
        let observed = |progress| Observation {
            status: view.status,
            dispatch: view.dispatch,
            report: view.report,
            progress,
            accepted_at,
            expires_at,
            reported_at,
        };
        if view.id != accepted.id()
            || accepted_at >= expires_at
            || view.links != accepted.receipt.links
            || view.template != request.template
            || view.sender_profile != request.sender_profile
            || view.channel != request.to.channel()
            || view.correlation_id != request.correlation_id
            || view.to.channel() != view.channel
            || reported_at.is_some_and(|at| at < accepted_at)
        {
            return Err(Failure::InvalidEvidence);
        }
        let derived = match (view.dispatch, view.report) {
            (MessageDispatch::Submitted, MessageReport::Delivered) => MessageStatus::Delivered,
            (MessageDispatch::Submitted, MessageReport::Undelivered) => MessageStatus::Failed,
            (_, MessageReport::Delivered | MessageReport::Undelivered) => {
                return Err(Failure::InvalidEvidence)
            }
            _ => view.dispatch.status(),
        };
        if derived != view.status
            || matches!(
                view.report,
                MessageReport::Sent | MessageReport::Delivered | MessageReport::Undelivered
            ) != reported_at.is_some()
        {
            return Err(Failure::InvalidEvidence);
        }
        let progress = notice.evidence.progress(
            view.status,
            view.dispatch,
            view.report,
            reported_at.is_some(),
        )?;
        if let Some(grant) = notice.grant {
            if expires_at > grant.expires_at()? {
                return Err(Failure::InvalidEvidence);
            }
            let (store, authority) = access.ok_or(Failure::Denied)?;
            match store.check_access(grant, authority).await {
                Ok(()) => (),
                Err(Failure::InactiveGrant) => return Ok(observed(Progress::InactiveGrant)),
                Err(_access_unconfirmed) => return Ok(observed(Progress::Unresolved)),
            }
        }
        Ok(observed(progress))
    }
}

/// The owner checks the account and prepares a submission before it stores
/// anything, so a typed refusal of either took nothing, and a refused connection
/// carried none. Its limit takes nothing either, but Notifications counts before it
/// looks for the key, so it says nothing about an earlier request. An answer
/// without a typed code can come from something in between, which may have
/// passed the request on.
fn submission_failure(error: NotificationsClientError) -> Failure {
    match error {
        NotificationsClientError::Problem {
            status: 400 | 404 | 405 | 413 | 415 | 422,
            ..
        } => Failure::Refused,
        NotificationsClientError::Problem {
            status: 401 | 403, ..
        } => Failure::NotAllowed,
        NotificationsClientError::Problem {
            status: 429,
            code,
            retry_after_seconds,
            ..
        } => Failure::Busy(retry_after_seconds, Some(code)),
        NotificationsClientError::Transport {
            kind: TransportKind::Connect,
        } => Failure::NotSent,
        _ => failure(error),
    }
}

fn lookup_failure(error: NotificationsClientError) -> Failure {
    match error {
        NotificationsClientError::Problem {
            status: 409,
            code: ProblemCode::ReceiptUnresolved,
            ..
        } => Failure::NoReceipt,
        _ => failure(error),
    }
}

fn failure(error: NotificationsClientError) -> Failure {
    match error {
        NotificationsClientError::Problem {
            status: 401 | 403, ..
        } => Failure::Denied,
        NotificationsClientError::Problem {
            code: ProblemCode::ReceiptUnresolved,
            ..
        } => Failure::Unknown,
        NotificationsClientError::Problem { status: 410, .. } => Failure::Expired,
        NotificationsClientError::Problem { status: 409, .. } => Failure::Binding,
        _ if error.is_outcome_unknown() => Failure::Unknown,
        _ => Failure::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_notifications_client::NotificationsProtocolFailure;

    #[test]
    fn the_same_request_goes_again_only_after_no_receipt() {
        let answer = |status, code| NotificationsClientError::Problem {
            status,
            code,
            trace_id: None,
            retry_after_seconds: None,
        };
        let limit = || NotificationsClientError::Problem {
            status: 429,
            code: ProblemCode::RateLimitExceeded,
            trace_id: None,
            retry_after_seconds: Some(7),
        };
        assert_eq!(
            submission_failure(limit()),
            Failure::Busy(Some(7), Some(ProblemCode::RateLimitExceeded))
        );
        // A gateway answers for itself, and never proves that nothing left.
        let gateway = |status| NotificationsClientError::Protocol {
            status,
            failure: NotificationsProtocolFailure::Status,
            trace_id: None,
        };
        for status in [401, 403, 429, 502, 503, 504] {
            assert_eq!(submission_failure(gateway(status)), Failure::Unknown);
        }
        // The owner took the message, and only its answer cannot be read.
        for unread in [
            NotificationsProtocolFailure::Body,
            NotificationsProtocolFailure::HeaderBounds,
            NotificationsProtocolFailure::MediaType,
        ] {
            let taken = NotificationsClientError::Protocol {
                status: 202,
                failure: unread,
                trace_id: None,
            };
            assert_eq!(submission_failure(taken), Failure::Unknown);
        }
        // Notifications checks the account first. A read of the message that it
        // denies says nothing about the submission before it.
        let denied = || answer(403, ProblemCode::ProfileNotAuthorized);
        assert_eq!(submission_failure(denied()), Failure::NotAllowed);
        assert_eq!(failure(denied()), Failure::Denied);
        // The read after an accepted submission has its own rule. Neither a
        // limit nor a closed port says there that the message never left.
        assert_eq!(failure(limit()), Failure::Unavailable);
        let unreachable = NotificationsClientError::Transport {
            kind: TransportKind::Connect,
        };
        assert_eq!(failure(unreachable), Failure::Unavailable);
        let closed_port = NotificationsClientError::Transport {
            kind: TransportKind::Connect,
        };
        assert_eq!(submission_failure(closed_port), Failure::NotSent);
        let lost = NotificationsClientError::Transport {
            kind: TransportKind::Timeout,
        };
        assert_eq!(submission_failure(lost), Failure::Unknown);
        for (status, expected) in [
            (401, Failure::NotAllowed),
            (403, Failure::NotAllowed),
            (422, Failure::Refused),
        ] {
            let refused = answer(status, ProblemCode::ReceiptUnresolved);
            assert_eq!(submission_failure(refused), expected);
        }
        // The lookup after either of them is what permits the same request.
        let absent = answer(409, ProblemCode::ReceiptUnresolved);
        assert_eq!(lookup_failure(absent), Failure::NoReceipt);
    }

    #[test]
    fn a_template_takes_lists_and_as_many_values_as_a_form_gives() {
        let template = Template::new(
            "desk",
            "reminder",
            "1",
            "en",
            ResultKind::Independent,
            Transport::Smtp,
            Evidence::Accepted,
        )
        .unwrap();
        let accepts = |data: Value| {
            let effect = Effect {
                institution: "city",
                run: "run-1",
                element: "notify",
                operation: "send",
                destination: "messaging.counter",
            };
            let to = registry_notifications_client::Recipient::Email("a@example.test".into());
            template
                .message(
                    effect,
                    &format!("sha256:{}", "1".repeat(64)),
                    &to,
                    data,
                    None,
                )
                .is_ok()
        };
        let many =
            |count: usize| Value::Object((0..count).map(|i| (format!("v{i}"), json!(i))).collect());
        assert!(accepts(json!({})));
        assert!(accepts(
            json!({"visits":[{"day":"Monday"},{"day":"Tuesday"}]})
        ));
        assert!(accepts(many(128)) && !accepts(many(129)));
        assert!(!accepts(json!({"visits":null})));
    }

    #[test]
    fn saved_receipt_matches_the_exact_recipient_and_queued_message() {
        let template = Template::new(
            "mobile",
            "reminder",
            "1",
            "en",
            ResultKind::Independent,
            Transport::SmsReports,
            Evidence::Delivered,
        )
        .unwrap();
        let message = |phone: &str| {
            template
                .message(
                    Effect {
                        institution: "city",
                        run: "run-1",
                        element: "notify",
                        operation: "send",
                        destination: "messaging.counter",
                    },
                    &format!("sha256:{}", "1".repeat(64)),
                    &registry_notifications_client::Recipient::Phone(phone.into()),
                    json!({"title":"Atlas"}),
                    None,
                )
                .unwrap()
        };
        let notice = message("+15555550100");
        let other = message("+15555550101");
        assert_eq!(notice.key(), other.key());
        let id = "b9798604-2861-4a82-bac3-b2a69ac054ea";
        let mut saved = Accepted {
            binding: notice.binding.clone(),
            receipt: MessageReceipt {
                id: id.into(),
                status: MessageStatus::Queued,
                links: MessageLinks::for_message(id),
            },
        };
        assert_eq!(saved.validate(&notice), Ok(()));
        assert_eq!(saved.validate(&other), Err(Failure::Binding));
        saved.receipt.status = MessageStatus::Delivered;
        assert_eq!(saved.validate(&notice), Err(Failure::InvalidEvidence));
        saved.receipt.status = MessageStatus::Queued;
        saved.receipt.links = MessageLinks::for_message("different");
        assert_eq!(saved.validate(&notice), Err(Failure::InvalidEvidence));
        saved.receipt.id = "different".into();
        assert_eq!(saved.validate(&notice), Err(Failure::InvalidEvidence));
    }

    #[test]
    fn a_grant_check_must_never_substitute_for_a_delivery_report() {
        let progress = |status, dispatch, report, timestamp| {
            Evidence::Delivered.progress(status, dispatch, report, timestamp)
        };
        use MessageDispatch::{Queued, Submitted};
        use MessageReport::{Delivered, Sent, Unavailable};
        let delivered = MessageStatus::Delivered;
        assert_eq!(
            progress(delivered, Submitted, Delivered, true),
            Ok(Progress::Confirmed)
        );
        assert_eq!(
            progress(MessageStatus::Submitted, Submitted, Sent, true),
            Ok(Progress::Waiting)
        );
        for (status, dispatch, report, timestamp) in [
            (delivered, Submitted, Delivered, false),
            (delivered, Submitted, Sent, true),
            (delivered, Submitted, Unavailable, false),
            (delivered, Queued, Delivered, true),
            (MessageStatus::Submitted, Submitted, Delivered, true),
        ] {
            assert_eq!(
                progress(status, dispatch, report, timestamp),
                Err(Failure::InvalidEvidence)
            );
        }
    }
}
