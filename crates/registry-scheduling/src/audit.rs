// SPDX-License-Identifier: Apache-2.0
//! Scheduling audit entries written through the platform audit writer.
//!
//! A commitment appends one `request` entry before its capacity transaction
//! opens and one `response` entry once the decision is known: after commit
//! for an allowed commitment, after rollback for a refused one. Both share a
//! correlation, which is also the `eventId` the response record carries.
//! A commitment nothing decided, because its transaction rolled back on a
//! failure, the environment records moved under it, or its idempotency key
//! was refused, still answers its request entry with an `unfinished`
//! response naming the reason. A capacity commit that is not acknowledged is
//! read back from the database before it is recorded: one that took effect is
//! answered and recorded as committed, one that rolled back as
//! `commitment.failed`, and one whose status cannot be read is recorded as
//! `commitment.unfinished`, never as failed, because it may have taken
//! effect. One that returns or is canceled without answering writes the
//! `commitment.unfinished` response when its request handle is dropped.
//! Request entries may carry verified call metadata. Principal and client
//! references are pseudonymized. Entries never carry a raw principal, grant,
//! claim identifier, or free-text reason.

use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditRequest, AuditUnavailable, AuditWriter, CallContextAudit,
    CallContextAuditError,
};
use registry_platform_oidc::call_context::VerifiedCallContext;
use serde_json::Value;
use uuid::Uuid;

use crate::http::REQUEST_CALL_CONTEXT;

/// The schema identifier every Scheduling audit entry carries.
pub const SCHEDULING_AUDIT_SCHEMA: &str = "registry-scheduling-audit/v1";

/// The schema identifier of the entries `schedulingctl apply` writes for one
/// package activation.
pub const ACTIVATION_AUDIT_SCHEMA: &str = "scheduling-activation-audit/v1";

/// The process-wide Scheduling audit destination.
#[derive(Clone, Debug)]
pub struct SchedulingAudit {
    writer: AuditWriter,
}

impl SchedulingAudit {
    #[must_use]
    pub fn new(writer: AuditWriter) -> Self {
        Self { writer }
    }

    /// Whether the destination can still accept entries.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Append one entry whose correlation is not a commitment's, such as a
    /// hook delivery attempt's.
    pub(crate) async fn append(&self, entry: AuditEntry) -> Result<(), AuditUnavailable> {
        self.writer.append(entry).await
    }

    /// Append the `request` entry of one audited operation. The caller opens
    /// no transaction unless this is accepted.
    pub async fn request(&self, correlation: Uuid, record: Value) -> Result<(), AuditUnavailable> {
        self.writer
            .append(AuditEntry::request(
                SCHEDULING_AUDIT_SCHEMA,
                correlation.to_string(),
                record,
            ))
            .await
    }

    /// Append the `request` entry of one audited operation and return the
    /// handle that owes its `response`. Dropped unanswered, the handle writes
    /// `unfinished` as the response under the same correlation.
    pub async fn begin(
        &self,
        correlation: Uuid,
        mut record: Value,
        unfinished: Value,
    ) -> Result<AuditRequest, AuditUnavailable> {
        // Enrich only the request copy. An unfinished response keeps its original fields.
        if let (Some(fields), Ok(Some(context))) = (
            record.as_object_mut(),
            REQUEST_CALL_CONTEXT.try_with(|slot| slot.get().map(|call| serde_json::json!(call))),
        ) {
            fields.insert("callContext".to_owned(), context);
        }
        self.writer
            .begin(
                SCHEDULING_AUDIT_SCHEMA,
                correlation.to_string(),
                record,
                unfinished,
            )
            .await
    }

    /// Append the `request` entry of one package activation, before the
    /// activation transaction opens. Refused, the activation writes nothing.
    pub async fn activation_request(
        &self,
        activation_id: Uuid,
        record: Value,
    ) -> Result<(), AuditUnavailable> {
        self.writer
            .append(AuditEntry::request(
                ACTIVATION_AUDIT_SCHEMA,
                activation_id.to_string(),
                record,
            ))
            .await
    }

    /// Append the `response` entry of one package activation, after its
    /// transaction committed or rolled back.
    pub async fn activation_response(
        &self,
        activation_id: Uuid,
        record: Value,
    ) -> Result<(), AuditUnavailable> {
        self.writer
            .append(AuditEntry::response(
                ACTIVATION_AUDIT_SCHEMA,
                activation_id.to_string(),
                record,
            ))
            .await
    }

    /// Append the `response` entry of one audited operation.
    pub async fn response(&self, correlation: Uuid, record: Value) -> Result<(), AuditUnavailable> {
        self.writer
            .append(AuditEntry::response(
                SCHEDULING_AUDIT_SCHEMA,
                correlation.to_string(),
                record,
            ))
            .await
    }
}

/// Scheduling refuses parties, so only function calls have a verified context.
pub(crate) fn call_context(
    hasher: &AuditKeyHasher,
    context: &VerifiedCallContext,
) -> Result<CallContextAudit, CallContextAuditError> {
    if context.function.is_none() {
        return Err(CallContextAuditError::InvalidField("function"));
    }
    context.to_audit(Some(hasher))
}

/// The `request` form of an authorization record: every field the decision
/// is taken over, without the `outcome` and `reason` only the decision names.
#[must_use]
pub fn request_record(mut record: Value) -> Value {
    if let Some(fields) = record.as_object_mut() {
        fields.remove("outcome");
        fields.remove("reason");
    }
    record
}

/// The `response` form of a commitment nothing decided: the request's fields
/// with the `unfinished` outcome and the closed `reason` it did not finish.
#[must_use]
pub fn unfinished_record(record: Value, reason: &str) -> Value {
    let mut record = request_record(record);
    if let Some(fields) = record.as_object_mut() {
        fields.insert("outcome".to_owned(), Value::String("unfinished".to_owned()));
        fields.insert("reason".to_owned(), Value::String(reason.to_owned()));
    }
    record
}

/// Stamp a `response` record with its audit identity, refusing a record that
/// already carries a different one.
#[must_use]
pub fn with_event_id(event_id: Uuid, mut record: Value) -> Option<Value> {
    let fields = record.as_object_mut()?;
    let event_id = event_id.to_string();
    match fields.get("eventId") {
        Some(Value::String(existing)) if existing == &event_id => {}
        Some(_) => return None,
        None => {
            fields.insert("eventId".to_owned(), Value::String(event_id));
        }
    }
    Some(record)
}

#[cfg(any(test, feature = "postgres-test"))]
mod capture {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use registry_platform_audit::AuditWriter;
    use serde_json::Value;

    use super::SchedulingAudit;

    #[derive(Default)]
    struct CaptureState {
        bytes: Vec<u8>,
        accepted_lines: Option<usize>,
        /// The writer recording here, so a read can wait for the entries it
        /// writes when a request handle is dropped.
        writer: Option<AuditWriter>,
    }

    /// The lines a test audit destination accepted, and a switch that makes
    /// it refuse every line past a count.
    #[derive(Clone, Default)]
    pub struct AuditCapture(Arc<Mutex<CaptureState>>);

    impl AuditCapture {
        /// Every accepted entry, parsed, in write order.
        #[must_use]
        pub fn entries(&self) -> Vec<Value> {
            let writer = self.0.lock().expect("audit capture").writer.clone();
            if let Some(writer) = writer {
                writer.wait_for_detached_entries();
            }
            let state = self.0.lock().expect("audit capture");
            String::from_utf8(state.bytes.clone())
                .expect("audit lines are UTF-8")
                .lines()
                .map(|line| serde_json::from_str(line).expect("audit line is JSON"))
                .collect()
        }

        /// The records of the accepted entries in `phase`, in write order.
        #[must_use]
        pub fn records(&self, phase: &str) -> Vec<Value> {
            self.entries()
                .into_iter()
                .filter(|entry| entry["phase"] == phase)
                .map(|entry| entry["record"].clone())
                .collect()
        }

        /// Refuse every line once `lines` in total have been accepted. A
        /// refused line stops the writer, as a failed destination does.
        pub fn refuse_after(&self, lines: usize) {
            self.0.lock().expect("audit capture").accepted_lines = Some(lines);
        }
    }

    impl Write for AuditCapture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut state = self.0.lock().expect("audit capture");
            let written = state.bytes.iter().filter(|byte| **byte == b'\n').count();
            if state.accepted_lines.is_some_and(|limit| written >= limit) {
                return Err(io::Error::other("audit destination refused the line"));
            }
            state.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SchedulingAudit {
        /// An audit destination held in memory, for tests.
        #[must_use]
        pub fn capture() -> (Self, AuditCapture) {
            let capture = AuditCapture::default();
            let writer = AuditWriter::from_line_sink(
                Box::new(capture.clone()),
                registry_platform_config::Posture::Production,
            );
            capture.0.lock().expect("audit capture").writer = Some(writer.clone());
            (Self::new(writer), capture)
        }
    }
}

#[cfg(any(test, feature = "postgres-test"))]
pub use capture::AuditCapture;

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        sync::{Arc, Condvar, Mutex},
        time::Duration,
    };

    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
        CallContextService, CallContextSigner, CallContextSigningInput, CallContextVerifier,
        RunCorrelation,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn a_response_record_is_stamped_with_its_identity_exactly_once() {
        let event_id = Uuid::new_v4();
        let record = with_event_id(event_id, json!({"event": "x"})).unwrap();
        assert_eq!(record["eventId"], event_id.to_string());
        // An agreeing stamp is accepted; a disagreeing one is refused.
        assert!(with_event_id(event_id, record.clone()).is_some());
        assert!(with_event_id(Uuid::new_v4(), json!({"eventId": "another"})).is_none());
    }

    #[test]
    fn a_request_record_omits_only_the_decision() {
        let record = request_record(json!({
            "actorKind": "service",
            "principalPseudonym": "p",
            "operation": "hold.create",
            "outcome": "allowed",
            "reason": "authorization.allowed",
        }));
        assert_eq!(
            record,
            json!({"actorKind": "service", "principalPseudonym": "p", "operation": "hold.create"})
        );
    }

    async fn verified_context(input: &CallContextSigningInput) -> VerifiedCallContext {
        let key = registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let keys = registry_platform_testing::jwks_from_private_jwk(&key).to_string();
        let signer =
            CallContextSigner::from_private_jwk("https://session.example.test", key).unwrap();
        let verifier =
            CallContextVerifier::from_jwks_bytes(signer.trust_domain(), keys.as_bytes()).unwrap();
        let signed = signer.sign(input, "bearer", 60).await.unwrap();
        verifier
            .verify_token(signed.as_str(), &input.audience, "bearer")
            .unwrap()
    }

    #[tokio::test]
    async fn a_direct_page_call_cannot_be_audited_as_a_function() {
        let input = CallContextSigningInput {
            call_id: Uuid::new_v4().simple().to_string(),
            audience: "scheduling".to_owned(),
            call: CallContextCall::DirectPageParty {
                person: CallContextPerson {
                    sign_in_issuer: "https://issuer.example.test".to_owned(),
                    subject: "portal-person".to_owned(),
                    sign_in: "main".to_owned(),
                },
                acting_for: ActingForContext {
                    register: "urn:people".to_owned(),
                    party: Uuid::new_v4().to_string(),
                },
            },
        };
        let context = verified_context(&input).await;
        assert_eq!(
            call_context(&AuditKeyHasher::unkeyed_dev_only(), &context),
            Err(CallContextAuditError::InvalidField("function"))
        );
    }

    #[tokio::test]
    async fn call_context_on_request_phase_only() {
        use registry_platform_audit::{derive_client_pseudonym, AuditHashSecret};

        let input = CallContextSigningInput {
            call_id: Uuid::new_v4().simple().to_string(),
            audience: "scheduling".to_owned(),
            call: CallContextCall::ServiceFunction {
                service: CallContextService::QueuedWebhook {
                    client: "booking-client".to_owned(),
                    caller_role: Some("partner".to_owned()),
                    run: RunCorrelation {
                        id: "run-1".to_owned(),
                        step: "reserve".to_owned(),
                        attempt: 2,
                    },
                    event_id: "event-1".to_owned(),
                },
                function: CallContextFunction {
                    function: "book".to_owned(),
                    service: "portal".to_owned(),
                    declaration_digest: format!("sha256:{}", "a".repeat(64)),
                },
                service_role: Some("booker".to_owned()),
            },
        };
        let context = verified_context(&input).await;
        let hasher = AuditKeyHasher::Keyed(AuditHashSecret::new(vec![0x42; 32]).unwrap());
        let context = call_context(&hasher, &context).unwrap();
        let (audit, capture) = SchedulingAudit::capture();
        let record = json!({"operation": "hold.create"});
        let unfinished = unfinished_record(record.clone(), "commitment.unfinished");
        let begin = audit.begin(Uuid::new_v4(), record, unfinished.clone());
        let request = REQUEST_CALL_CONTEXT
            .scope(context.into(), begin)
            .await
            .unwrap();
        drop(request);

        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(
            entries[0]["record"],
            json!({
                "operation": "hold.create",
                "callContext": {
                    "callerKind": "service",
                    "callId": input.call_id,
                    "function": "book",
                    "declarationDigest": format!("sha256:{}", "a".repeat(64)),
                    "via": "webhook",
                    "runId": "run-1",
                    "runStep": "reserve",
                    "runAttempt": 2,
                    "webhookEventId": "event-1",
                    "callerRole": "partner",
                    "serviceRole": "booker",
                    "clientPseudonym": derive_client_pseudonym(&hasher, "booking-client").unwrap(),
                }
            })
        );
        assert!(!entries[0].to_string().contains("booking-client"));
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"], unfinished);
    }

    #[tokio::test]
    async fn absent_context_record_unchanged() {
        let (audit, capture) = SchedulingAudit::capture();
        let correlation = Uuid::new_v4();
        let record = json!({"operation": "appointment.create"});
        let unfinished = unfinished_record(record.clone(), "commitment.unfinished");
        let request = audit.begin(correlation, record, unfinished).await.unwrap();
        drop(request);

        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert_eq!(entry["schema"], "registry-scheduling-audit/v1");
        }
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(
            entries[0]["record"],
            json!({"operation": "appointment.create"})
        );
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(
            entries[1]["record"],
            json!({
                "operation": "appointment.create",
                "outcome": "unfinished",
                "reason": "commitment.unfinished",
            })
        );
    }

    #[tokio::test]
    async fn request_and_response_share_one_correlation_under_the_schema() {
        let (audit, capture) = SchedulingAudit::capture();
        let correlation = Uuid::new_v4();
        audit
            .request(correlation, json!({"operation": "hold.create"}))
            .await
            .unwrap();
        audit
            .response(
                correlation,
                json!({"operation": "hold.create", "outcome": "allowed"}),
            )
            .await
            .unwrap();
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        for entry in &entries {
            assert_eq!(entry["schema"], SCHEDULING_AUDIT_SCHEMA);
            assert_eq!(entry["correlation"], correlation.to_string());
        }
    }

    #[tokio::test]
    async fn a_refused_line_stops_the_destination() {
        let (audit, capture) = SchedulingAudit::capture();
        capture.refuse_after(0);
        assert!(audit
            .request(Uuid::new_v4(), json!({"operation": "hold.create"}))
            .await
            .is_err());
        assert!(capture.entries().is_empty());
        assert!(!audit.ready().await);
    }

    /// A line sink that holds every write until the test opens it, as a
    /// standard output nobody reads does.
    #[derive(Clone, Default)]
    struct HeldSink(Arc<(Mutex<bool>, Condvar)>);

    impl HeldSink {
        fn open(&self) {
            *self.0 .0.lock().expect("held sink") = true;
            self.0 .1.notify_all();
        }
    }

    impl Write for HeldSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut open = self.0 .0.lock().expect("held sink");
            while !*open {
                open = self.0 .1.wait(open).expect("held sink");
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Whether the destination reports `ready` within `limit`.
    async fn readiness_becomes(audit: &SchedulingAudit, ready: bool, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        while tokio::time::Instant::now() < deadline {
            if audit.ready().await == ready {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_destination_is_not_ready_until_it_drains() {
        let sink = HeldSink::default();
        let audit = SchedulingAudit::new(AuditWriter::from_line_sink(
            Box::new(sink.clone()),
            registry_platform_config::Posture::Production,
        ));
        assert!(audit.ready().await);

        // The destination stops taking lines. The request waiting on it is
        // answered with a refusal, and readiness follows the stall.
        let answered = tokio::time::timeout(
            Duration::from_secs(60),
            audit.request(Uuid::new_v4(), json!({"operation": "hold.create"})),
        )
        .await;
        let not_ready_while_stalled =
            readiness_becomes(&audit, false, Duration::from_secs(30)).await;
        sink.open();
        assert!(
            matches!(answered, Ok(Err(_))),
            "a request waiting on a stalled destination is refused: {answered:?}"
        );
        assert!(not_ready_while_stalled);

        // The destination drains: readiness returns and requests are accepted
        // again, with no restart.
        assert!(readiness_becomes(&audit, true, Duration::from_secs(30)).await);
        audit
            .request(Uuid::new_v4(), json!({"operation": "hold.create"}))
            .await
            .expect("the drained destination accepts requests");
    }
}
