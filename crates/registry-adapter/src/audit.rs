// SPDX-License-Identifier: Apache-2.0

//! The facade's audit journal, written through the platform
//! [`AuditWriter`] every Registry Stack runtime uses.
//!
//! Each exchange is one `request` entry and its `response` entries, both
//! correlated by the exchange id. The `request` entry carries the
//! `exchangeCreated` event and is accepted by the destination before the
//! source is called (synced to disk with `file`, handed to the collector
//! with `stdout`): a refused `request` entry refuses the call, and no source
//! I/O happens. The
//! `response` entry carries the events that followed (sends, redeliveries,
//! handled failures, breaker events, resume steps and recovery checks) and
//! the outcome. A refusal that calls no source is one `response` entry. An
//! exchange that ends without a `response` entry, because the process
//! failed, a write's custody did not commit or the task was cancelled, is
//! answered `unfinished` by the writer.
//!
//! Every entry is value-free: identifiers, closed classes and codes only,
//! never a request or response body, a field value, a filled query string, a
//! token or a secret. The caller is a keyed reference under the deployment's
//! audit hash key. The writer records the declared posture on every line.

use std::time::SystemTime;

use registry_adapter_core::AdapterRuntimeConfig;
use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditProfile, AuditRequest, AuditUnavailable,
    AuditUnavailableReason, AuditWriter,
};
use registry_platform_config::{Posture, SecretResolver};
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::serve::{Caller, ServeError};

/// The schema every facade audit entry carries.
pub const AUDIT_SCHEMA: &str = "adapter-audit/v1";

/// The keyed-reference class of a verified caller: the issuer that verified
/// its token and its subject.
const CALLER_REFERENCE_CLASS: &str = "adapter-caller-v1";

/// The event that opens an exchange's `request` entry.
pub const EXCHANGE_CREATED: &str = "exchangeCreated";

/// One value-free audit event of an exchange. It carries identifiers,
/// classes and codes only: never a request payload, a response payload, a
/// field value, or a filled query string.
#[derive(Clone, Debug)]
pub struct AuditEvent {
    /// The closed Camel kind, for example `exchangeCreated`.
    pub event_kind: &'static str,
    /// The exchange the event belongs to: the entry's correlation.
    pub exchange_id: String,
    /// The concrete operation the exchange serves.
    pub operation: String,
    /// The keyed reference of the verified caller.
    pub caller_ref: String,
    /// The route serving the event.
    pub route_id: String,
    /// Value-free per-kind facts (endpoint id, method, status, duration,
    /// response size and digest, error class, problem code, a send's
    /// delivery certainty: `maybe-sent` or `not-sent`) as a bounded JSON
    /// object, or none.
    pub detail: Option<String>,
}

/// The keyed reference profile and the audit writer one facade process
/// audits with. Clones share the writer.
#[derive(Clone)]
pub struct FacadeAudit {
    writer: AuditWriter,
    hasher: AuditKeyHasher,
    /// The deployment id, the scope of every keyed reference.
    scope: String,
}

impl std::fmt::Debug for FacadeAudit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FacadeAudit")
            .field("writer", &self.writer)
            .field("hasher", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl FacadeAudit {
    /// Resolve the audit hash key and open the one writer this process
    /// appends to for its whole lifetime, recording `posture` on every line.
    /// The file destination takes its single-writer lock here, so a second
    /// process configured with the same path refuses to start.
    ///
    /// # Errors
    ///
    /// A configuration refusal that names the audit member at fault: an
    /// unresolvable or short key, a destination the shared rules refuse, or
    /// one the writer cannot open.
    pub async fn open(
        runtime: &AdapterRuntimeConfig,
        resolver: &SecretResolver,
        posture: Posture,
    ) -> Result<Self, ServeError> {
        let profile = audit_profile(runtime, resolver)?;
        // The refusal `adapterctl check` reports, worded once for both.
        let destination = runtime.audit.destination().map_err(|error| {
            ServeError::Configuration(format!(
                "audit: the destination is refused: {}",
                registry_adapter_core::audit_destination_finding(&error).message
            ))
        })?;
        let writer = AuditWriter::open(destination, posture)
            .await
            .map_err(|error| {
                ServeError::Configuration(format!(
                    "audit: the destination could not be opened: {}",
                    error.operator_description()
                ))
            })?;
        Ok(Self::new(writer, profile, runtime.id.as_str()))
    }

    /// A handle over an opened writer and profile, scoped to `deployment`.
    #[must_use]
    pub fn new(writer: AuditWriter, profile: AuditProfile, deployment: &str) -> Self {
        Self {
            writer,
            hasher: profile.key_hasher(),
            scope: deployment.to_owned(),
        }
    }

    /// The keyed reference of a verified caller, bound to the issuer that
    /// verified its token and its subject, under this deployment.
    #[must_use]
    pub fn caller_reference(&self, caller: &Caller) -> String {
        let canonical = json!({"issuer": caller.issuer, "subject": caller.reference}).to_string();
        self.hasher
            .audit_reference_hash(CALLER_REFERENCE_CLASS, &self.scope, &canonical)
            .expect("the caller class and its canonical input are not empty")
    }

    /// Whether the writer still accepts entries.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Append the `request` entry of the exchange `created` opens and return
    /// the handle that owes its `response`. Hold it until the exchange
    /// answers: dropped unanswered, it writes the `unfinished` response.
    ///
    /// # Errors
    ///
    /// The writer refused the entry: the caller performs no source I/O.
    pub async fn begin(
        &self,
        created: (AuditEvent, SystemTime),
    ) -> Result<AuditRequest, AuditUnavailable> {
        let (event, at) = created;
        let correlation = event.exchange_id.clone();
        let unfinished = record(&event, Some("unfinished"), Vec::new());
        let request = record(&event, None, vec![event_value(&event, at)]);
        self.writer
            .begin(AUDIT_SCHEMA, correlation, request, unfinished)
            .await
    }

    /// Record `events` of one exchange. A batch that opens with
    /// `exchangeCreated` is a whole exchange that called no source: its
    /// `request` entry and then one `response` entry with the rest. Any other
    /// batch is one `response` entry, which answers the exchange's open
    /// `request` entry.
    ///
    /// # Errors
    ///
    /// The writer refused an entry.
    pub async fn record(
        &self,
        mut events: Vec<(AuditEvent, SystemTime)>,
    ) -> Result<(), AuditUnavailable> {
        let Some((first, _)) = events.first() else {
            return Ok(());
        };
        let first = first.clone();
        if first.event_kind == EXCHANGE_CREATED {
            let created = events.remove(0);
            let request = self.begin(created).await?;
            return request.finish(response_record(&first, &events)).await;
        }
        self.writer
            .append(AuditEntry::response(
                AUDIT_SCHEMA,
                first.exchange_id.clone(),
                response_record(&first, &events),
            ))
            .await
    }
}

/// Log why the writer refused an entry, as a structured `reason` field. The
/// reason is a closed class and names no entry content, so an entry the
/// writer will refuse every time is told apart from a failing destination.
pub fn report_refusal(error: &AuditUnavailable) {
    tracing::error!(
        reason = refusal_reason(error.reason()),
        "the audit journal refused an entry"
    );
}

fn refusal_reason(reason: AuditUnavailableReason) -> &'static str {
    match reason {
        AuditUnavailableReason::InvalidEntry => "invalid-entry",
        AuditUnavailableReason::EntryTooLarge => "entry-too-large",
        AuditUnavailableReason::WriteFailed => "write-failed",
        AuditUnavailableReason::Stopped => "stopped",
        AuditUnavailableReason::Stalled => "stalled",
    }
}

/// Resolve the audit hash key `audit.hashKeyRef` names into the profile
/// every keyed reference is derived from.
fn audit_profile(
    runtime: &AdapterRuntimeConfig,
    resolver: &SecretResolver,
) -> Result<AuditProfile, ServeError> {
    let invalid = |what: &str| ServeError::Configuration(format!("audit.hashKeyRef: {what}"));
    let secret = resolver
        .resolve_reference(&runtime.audit.key.hash_key_ref)
        .map_err(|_| invalid("the reference could not be resolved"))?;
    AuditProfile::production_from_secret_bytes(Zeroizing::new(secret.expose_secret().to_vec()))
        .map_err(|_| invalid("the key is shorter than 32 bytes"))
}

/// The outcome a response entry reports, from the terminal event it holds.
fn outcome(events: &[(AuditEvent, SystemTime)]) -> &'static str {
    events
        .iter()
        .rev()
        .find_map(|(event, _)| match event.event_kind {
            "exchangeCompleted" => Some("completed"),
            "exchangeFailed" => Some("failed"),
            "exchangeAccepted" => Some("accepted"),
            "callRefused" => Some("refused"),
            _ => None,
        })
        .unwrap_or("answered")
}

fn response_record(first: &AuditEvent, events: &[(AuditEvent, SystemTime)]) -> Value {
    record(
        first,
        Some(outcome(events)),
        events
            .iter()
            .map(|(event, at)| event_value(event, *at))
            .collect(),
    )
}

fn record(event: &AuditEvent, outcome: Option<&str>, events: Vec<Value>) -> Value {
    let mut record = Map::new();
    record.insert("operation".to_owned(), json!(event.operation));
    record.insert("callerRef".to_owned(), json!(event.caller_ref));
    if let Some(outcome) = outcome {
        record.insert("outcome".to_owned(), json!(outcome));
    }
    record.insert("events".to_owned(), Value::Array(events));
    Value::Object(record)
}

fn event_value(event: &AuditEvent, at: SystemTime) -> Value {
    let mut value = Map::new();
    value.insert("kind".to_owned(), json!(event.event_kind));
    value.insert("at".to_owned(), json!(instant(at)));
    value.insert("routeId".to_owned(), json!(event.route_id));
    if let Some(detail) = event
        .detail
        .as_deref()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
    {
        value.insert("detail".to_owned(), detail);
    }
    Value::Object(value)
}

/// An event instant in RFC 3339, UTC.
fn instant(at: SystemTime) -> String {
    OffsetDateTime::from(at)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unrepresentable".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        fn entries(&self) -> Vec<Value> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    struct Refusing;

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the destination is gone"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the destination is gone"))
        }
    }

    fn audit(sink: impl Write + Send + 'static) -> FacadeAudit {
        FacadeAudit::new(
            AuditWriter::from_line_sink(Box::new(sink), Posture::Development),
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![7; 32])).unwrap(),
            "deployment",
        )
    }

    fn event(kind: &'static str, detail: Option<Value>) -> (AuditEvent, SystemTime) {
        (
            AuditEvent {
                event_kind: kind,
                exchange_id: "exchange-1".to_owned(),
                operation: "retrieve".to_owned(),
                caller_ref: "hmac-sha256:caller".to_owned(),
                route_id: "read".to_owned(),
                detail: detail.map(|value| value.to_string()),
            },
            SystemTime::UNIX_EPOCH,
        )
    }

    fn caller(issuer: &str, subject: &str) -> Caller {
        Caller {
            reference: subject.to_owned(),
            issuer: issuer.to_owned(),
            client_id: "client".to_owned(),
            scopes: Vec::new(),
            scope_claim: Arc::from("scope"),
        }
    }

    #[tokio::test]
    async fn an_exchange_is_a_request_entry_then_a_response_entry_with_its_outcome() {
        let lines = Lines::default();
        let audit = audit(lines.clone());
        let request = audit
            .begin(event(EXCHANGE_CREATED, Some(json!({"trace": "t"}))))
            .await
            .unwrap();
        audit
            .record(vec![
                event(
                    "exchangeSent",
                    Some(json!({"endpoint": "e", "status": 200})),
                ),
                event("exchangeCompleted", None),
            ])
            .await
            .unwrap();
        assert!(request.is_answered());
        drop(request);
        audit.writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:#?}");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[0]["schema"], AUDIT_SCHEMA);
        assert_eq!(entries[0]["posture"], "development");
        assert_eq!(entries[0]["correlation"], "exchange-1");
        assert_eq!(entries[0]["record"]["events"][0]["kind"], EXCHANGE_CREATED);
        assert_eq!(entries[0]["record"]["events"][0]["detail"]["trace"], "t");
        assert!(entries[0]["record"].get("outcome").is_none());
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["correlation"], "exchange-1");
        assert_eq!(entries[1]["record"]["outcome"], "completed");
        assert_eq!(entries[1]["record"]["events"][0]["routeId"], "read");
        assert_eq!(
            entries[1]["record"]["events"][0]["at"],
            "1970-01-01T00:00:00Z"
        );
        assert!(entries[1]["record"]["events"][1].get("detail").is_none());
    }

    #[tokio::test]
    async fn an_exchange_that_ends_unanswered_is_recorded_unfinished() {
        let lines = Lines::default();
        let audit = audit(lines.clone());
        let request = audit.begin(event(EXCHANGE_CREATED, None)).await.unwrap();
        drop(request);
        audit.writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:#?}");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"]["outcome"], "unfinished");
        assert_eq!(entries[1]["record"]["events"], json!([]));
    }

    #[tokio::test]
    async fn a_batch_that_opens_an_exchange_is_paired_at_once() {
        let lines = Lines::default();
        let audit = audit(lines.clone());
        audit
            .record(vec![
                event(EXCHANGE_CREATED, None),
                event(
                    "exchangeFailed",
                    Some(json!({"class": "facade.invalid-request"})),
                ),
            ])
            .await
            .unwrap();
        audit
            .record(vec![event("callRefused", None)])
            .await
            .unwrap();
        audit.writer.wait_for_detached_entries();
        let entries = lines.entries();
        let phases: Vec<&str> = entries
            .iter()
            .map(|entry| entry["phase"].as_str().unwrap())
            .collect();
        assert_eq!(phases, ["request", "response", "response"]);
        assert_eq!(entries[1]["record"]["outcome"], "failed");
        assert_eq!(entries[2]["record"]["outcome"], "refused");
    }

    #[tokio::test]
    async fn a_refused_request_entry_is_reported_to_the_caller() {
        let audit = audit(Refusing);
        assert!(audit.begin(event(EXCHANGE_CREATED, None)).await.is_err());
        assert!(!audit.ready().await);
    }

    #[test]
    fn a_caller_reference_is_keyed_and_bound_to_the_issuer() {
        let audit = audit(Lines::default());
        let first = audit.caller_reference(&caller("https://one.example", "subject"));
        assert!(first.starts_with("hmac-sha256:"), "{first}");
        assert!(!first.contains("subject"));
        assert_eq!(
            first,
            audit.caller_reference(&caller("https://one.example", "subject"))
        );
        assert_ne!(
            first,
            audit.caller_reference(&caller("https://two.example", "subject"))
        );
    }

    #[derive(Clone, Default)]
    struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLog;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[tokio::test]
    async fn a_refusal_is_logged_with_its_reason_and_no_entry_content() {
        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // An entry the writer refuses every time: its correlation is empty.
        let (mut invalid, at) = event(EXCHANGE_CREATED, Some(json!({"marker": "value-7c1"})));
        invalid.exchange_id = String::new();
        let refused = audit(Lines::default())
            .begin((invalid, at))
            .await
            .unwrap_err();
        report_refusal(&refused);
        // A destination that fails.
        let failed = audit(Refusing)
            .begin(event(EXCHANGE_CREATED, None))
            .await
            .unwrap_err();
        report_refusal(&failed);
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let refusals: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("the audit journal refused an entry"))
            .collect();
        assert_eq!(refusals.len(), 2, "{text}");
        assert!(refusals[0].contains("reason=\"invalid-entry\""), "{text}");
        assert!(refusals[1].contains("reason=\"write-failed\""), "{text}");
        assert!(!text.contains("value-7c1"), "{text}");
    }
}
