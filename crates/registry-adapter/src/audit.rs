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
//! the outcome. An exchange whose events outgrow one entry writes them across
//! several `response` entries in order, each numbered by its `part` and
//! carrying the exchange's outcome. A refusal that calls no source is one
//! `response` entry. An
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

/// The serialized event bytes one `response` entry holds before the next
/// event opens another part. The writer refuses an entry over 1 MiB; this
/// leaves 256 KiB for the envelope, the record's own members and one more
/// event. One event is bounded well under that: its route id holds at most
/// 512 characters (2 KiB) and its detail at most [`MAX_EVENT_DETAIL_BYTES`].
const RESPONSE_PART_EVENT_BYTES: usize = 768 * 1024;

/// The largest serialized `detail` one event records, the bound the
/// journal's detail column held. A larger detail is recorded as a
/// value-free omission marker and logged, so one event always fits a part.
const MAX_EVENT_DETAIL_BYTES: usize = 16 * 1024;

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
            let finding = registry_adapter_core::audit_destination_finding(&error);
            refused(&finding.path, &finding.message, &finding.suggested_action)
        })?;
        let writer = AuditWriter::open(destination, posture)
            .await
            .map_err(|error| {
                refused(
                    "/audit/path",
                    &error.operator_description(),
                    "Give the runtime user a directory it can write at audit.path, \
                     or set audit.destination to stdout.",
                )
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

    /// The keyed hasher of this deployment's audit key, which the shared
    /// call-context audit record derives its pseudonyms and party references
    /// from, as every product on this writer does.
    #[must_use]
    pub fn key_hasher(&self) -> &AuditKeyHasher {
        &self.hasher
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
        // An empty batch would leave an exchange's held request to record
        // `unfinished` though the caller was answered.
        debug_assert!(
            !events.is_empty(),
            "an audit batch holds at least one event"
        );
        let Some((first, _)) = events.first() else {
            return Ok(());
        };
        let first = first.clone();
        if first.event_kind == EXCHANGE_CREATED {
            let created = events.remove(0);
            let mut request = self.begin(created).await?;
            for part in response_records(&first, &events) {
                request.respond(part).await?;
            }
            return Ok(());
        }
        for part in response_records(&first, &events) {
            self.writer
                .append(AuditEntry::response(
                    AUDIT_SCHEMA,
                    first.exchange_id.clone(),
                    part,
                ))
                .await?;
        }
        Ok(())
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
    let secret = resolver
        .resolve_reference(&runtime.audit.key.hash_key_ref)
        .map_err(|error| {
            refused(
                "/audit/hashKeyRef",
                &error.to_string(),
                error.suggested_action(),
            )
        })?;
    AuditProfile::production_from_secret_bytes(Zeroizing::new(secret.expose_secret().to_vec()))
        .map_err(|_| {
            refused(
                "/audit/hashKeyRef",
                "the key is shorter than 32 bytes",
                "Store at least 32 random bytes in the secret audit.hashKeyRef names.",
            )
        })
}

/// A startup refusal of the audit block, printed as a configuration
/// refusal is: its code, the member, what is wrong and the fix.
fn refused(pointer: &str, message: &str, action: &str) -> ServeError {
    ServeError::Configuration(format!(
        "the configuration was refused: error[{}] {pointer}\n  {message}\n  next: {action}",
        registry_adapter_core::CheckCode::RuntimeInvalidAudit.code()
    ))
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

/// The `response` records of an exchange: one, or several numbered parts
/// when its events outgrow [`RESPONSE_PART_EVENT_BYTES`]. Every part carries
/// the exchange's outcome.
fn response_records(first: &AuditEvent, events: &[(AuditEvent, SystemTime)]) -> Vec<Value> {
    let outcome = outcome(events);
    let mut parts: Vec<Vec<Value>> = vec![Vec::new()];
    let mut part_bytes = 0;
    for (event, at) in events {
        let value = event_value(event, *at);
        let bytes = value.to_string().len() + 1;
        let current = parts.last_mut().expect("there is always a current part");
        if !current.is_empty() && part_bytes + bytes > RESPONSE_PART_EVENT_BYTES {
            parts.push(vec![value]);
            part_bytes = bytes;
        } else {
            current.push(value);
            part_bytes += bytes;
        }
    }
    let count = parts.len();
    parts
        .into_iter()
        .enumerate()
        .map(|(index, events)| {
            let mut part = record(first, Some(outcome), events);
            if count > 1 {
                part["part"] = json!({"index": index + 1, "count": count});
            }
            part
        })
        .collect()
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
    if let Some(text) = event.detail.as_deref() {
        if text.len() > MAX_EVENT_DETAIL_BYTES {
            tracing::error!(
                event_kind = event.event_kind,
                bytes = text.len(),
                "an audit event detail exceeds its bound and is recorded as omitted"
            );
            value.insert(
                "detail".to_owned(),
                json!({"omitted": "over-limit", "bytes": text.len()}),
            );
        } else if let Ok(detail) = serde_json::from_str::<Value>(text) {
            value.insert("detail".to_owned(), detail);
        }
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

    /// The writer's entry cap, which every line it accepted stays within.
    const WRITER_ENTRY_CAP: usize = 1024 * 1024;

    /// The send pairs of a long exchange, after its `exchangeCreated`, and
    /// its terminal `exchangeCompleted`, each identifier `id` long.
    fn long_exchange(sends: usize, id: &str) -> Vec<(AuditEvent, SystemTime)> {
        let at = SystemTime::UNIX_EPOCH;
        let event = |kind: &'static str, detail: Option<Value>| AuditEvent {
            event_kind: kind,
            exchange_id: "exchange-1".to_owned(),
            operation: id.to_owned(),
            caller_ref: "hmac-sha256:caller".to_owned(),
            route_id: id.to_owned(),
            detail: detail.map(|value| value.to_string()),
        };
        let sending = json!({"endpoint": id, "method": "GET", "operation": id,
            "auth": [{"event": "tokenRequested"}, {"event": "tokenIssued"}]});
        let sent = json!({"endpoint": id, "status": 200, "durationMs": u64::MAX,
            "responseBytes": u64::MAX, "digest": format!("sha256:{}", "f".repeat(64))});
        let mut events = vec![(event(EXCHANGE_CREATED, None), at)];
        for _ in 0..sends {
            events.push((event("exchangeSending", Some(sending.clone())), at));
            events.push((event("exchangeSent", Some(sent.clone())), at));
        }
        events.push((event("exchangeCompleted", None), at));
        events
    }

    /// Check every line fits the writer's cap, and that the response parts
    /// carry the exchange's events in order, numbered, each with its
    /// outcome. Returns the number of response parts.
    fn assert_parts_fit(lines: &Lines, sends: usize) -> usize {
        let bytes = lines.0.lock().unwrap().clone();
        let text = String::from_utf8(bytes).unwrap();
        let mut entries = text.lines();
        let request: Value = serde_json::from_str(entries.next().unwrap()).unwrap();
        assert_eq!(request["phase"], "request");
        let mut kinds = Vec::new();
        let mut count = None;
        let mut parts = 0;
        for line in entries {
            assert!(line.len() < WRITER_ENTRY_CAP, "{} bytes", line.len());
            let entry: Value = serde_json::from_str(line).unwrap();
            parts += 1;
            assert_eq!(entry["phase"], "response");
            assert_eq!(entry["correlation"], "exchange-1");
            assert_eq!(entry["record"]["outcome"], "completed");
            assert_eq!(entry["record"]["part"]["index"], parts);
            let part_count = entry["record"]["part"]["count"].as_u64().unwrap();
            assert_eq!(*count.get_or_insert(part_count), part_count);
            kinds.extend(
                entry["record"]["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|event| event["kind"].as_str().unwrap().to_owned()),
            );
        }
        assert_eq!(count, Some(parts as u64));
        assert_eq!(kinds.len(), sends * 2 + 1);
        assert!(kinds
            .chunks(2)
            .take(sends)
            .all(|pair| pair == ["exchangeSending", "exchangeSent"]));
        assert_eq!(kinds.last().unwrap(), "exchangeCompleted");
        parts
    }

    #[tokio::test]
    async fn an_exchange_at_the_largest_upstream_budget_fits_every_response_part() {
        // `maximumUpstreamCalls` allows 100,000 sends, each a sending and a
        // sent event. One entry could not hold them under the writer's cap.
        let sends = 100_000;
        let lines = Lines::default();
        let audit = audit(lines.clone());
        audit
            .record(long_exchange(sends, "fetch-cases-page"))
            .await
            .unwrap();
        audit.writer.wait_for_detached_entries();
        assert!(assert_parts_fit(&lines, sends) > 1);
    }

    #[tokio::test]
    async fn a_part_of_events_with_the_longest_identifiers_fits_the_entry_cap() {
        // An identifier holds at most 512 characters; four-byte characters
        // make each event as large as one can be.
        let id = "\u{1F600}".repeat(registry_platform_yaml::MAXIMUM_EXTERNAL_ID_CHARS);
        let sends = 400;
        let lines = Lines::default();
        let audit = audit(lines.clone());
        let request = audit
            .begin(long_exchange(sends, &id).remove(0))
            .await
            .unwrap();
        let mut rest = long_exchange(sends, &id);
        rest.remove(0);
        audit.record(rest).await.unwrap();
        assert!(request.is_answered());
        drop(request);
        audit.writer.wait_for_detached_entries();
        assert!(assert_parts_fit(&lines, sends) > 1);
    }

    #[tokio::test]
    async fn a_short_exchange_is_one_response_entry_without_a_part() {
        let lines = Lines::default();
        let audit = audit(lines.clone());
        audit.record(long_exchange(3, "read")).await.unwrap();
        audit.writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:#?}");
        assert!(entries[1]["record"].get("part").is_none());
        assert_eq!(entries[1]["record"]["events"].as_array().unwrap().len(), 7);
    }

    /// A destination that takes `lines` lines and refuses every write after.
    #[derive(Clone)]
    struct FailsAfter {
        taken: Lines,
        lines: Arc<Mutex<usize>>,
    }

    impl Write for FailsAfter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut left = self.lines.lock().unwrap();
            if *left == 0 {
                return Err(std::io::Error::other("the destination is full"));
            }
            *left -= bytes.iter().filter(|byte| **byte == b'\n').count();
            self.taken.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_refused_later_part_leaves_fewer_parts_than_its_count_and_refuses_the_exchange() {
        let taken = Lines::default();
        // The request entry and the first response part only.
        let audit = audit(FailsAfter {
            taken: taken.clone(),
            lines: Arc::new(Mutex::new(2)),
        });
        let refused = audit
            .record(long_exchange(100_000, "fetch-cases-page"))
            .await;
        assert!(refused.is_err(), "the caller is answered with the refusal");
        audit.writer.wait_for_detached_entries();
        let entries = taken.entries();
        assert_eq!(entries.len(), 2, "no unfinished entry follows a part");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["record"]["part"]["index"], 1);
        assert!(entries[1]["record"]["part"]["count"].as_u64().unwrap() > 1);
        assert!(!audit.ready().await);
    }

    #[test]
    fn an_event_detail_over_its_bound_is_recorded_as_omitted() {
        let (mut large, at) = event("exchangeSent", None);
        large.detail = Some(json!({"endpoint": "e".repeat(MAX_EVENT_DETAIL_BYTES)}).to_string());
        let value = event_value(&large, at);
        assert_eq!(value["detail"]["omitted"], "over-limit");
        assert!(!value.to_string().contains(&"e".repeat(64)));
        let (bounded, at) = event("exchangeSent", Some(json!({"status": 200})));
        assert_eq!(event_value(&bounded, at)["detail"]["status"], 200);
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

    fn audit_runtime(audit: Value) -> AdapterRuntimeConfig {
        crate::serve::test_runtime(json!({
            "id": "audit-refusals",
            "endpoints": [],
            "listener": {"bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext"},
            "database": {"runtimeUrlRef": "secret:env/DB", "migrationUrlRef": "secret:env/DB"},
            "oidc": {"issuers": {"staff": {
                "issuer": "https://staff.example.test",
                "audience": "api",
                "allowedClients": ["staff-client"]
            }}},
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "audit": audit
        }))
    }

    async fn open_refusal(audit: Value, resolver: &SecretResolver) -> String {
        match FacadeAudit::open(&audit_runtime(audit), resolver, Posture::Production).await {
            Err(ServeError::Configuration(message)) => message,
            Err(other) => panic!("expected a configuration refusal, got {other}"),
            Ok(_) => panic!("expected a configuration refusal"),
        }
    }

    #[tokio::test]
    async fn an_audit_block_the_runtime_cannot_open_is_refused_with_its_code_and_fix() {
        use registry_platform_config::SecretProvider;
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let short = root.path().join("short-key");
        std::fs::write(&short, [7; 16]).unwrap();
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(root.path().join("full-key"), [7; 32]).unwrap();
        std::fs::set_permissions(
            root.path().join("full-key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let resolver = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let prefix = "the configuration was refused: error[adapter.runtime.invalid-audit]";

        assert_eq!(
            open_refusal(
                json!({"hashKeyRef": "secret:env/AUDIT_KEY", "destination": "stdout"}),
                &resolver
            )
            .await,
            format!(
                "{prefix} /audit/hashKeyRef\n  the secret reference uses a disabled provider\n  \
                 next: Enable the reference's provider under secretProviders in the runtime file."
            )
        );
        assert_eq!(
            open_refusal(
                json!({"hashKeyRef": "secret:file/short-key", "destination": "stdout"}),
                &resolver
            )
            .await,
            format!(
                "{prefix} /audit/hashKeyRef\n  the key is shorter than 32 bytes\n  \
                 next: Store at least 32 random bytes in the secret audit.hashKeyRef names."
            )
        );
        // A file where the audit directory should be: the writer cannot
        // create the directory, so the destination cannot be opened.
        let blocked = root.path().join("not-a-directory");
        std::fs::write(&blocked, b"").unwrap();
        let message = open_refusal(
            json!({
                "hashKeyRef": "secret:file/full-key",
                "path": blocked.join("audit.jsonl").to_str().unwrap(),
                "retentionDays": 90
            }),
            &resolver,
        )
        .await;
        assert!(
            message.starts_with(&format!(
                "{prefix} /audit/path\n  the audit file could not be opened"
            )),
            "{message}"
        );
        assert!(
            message.ends_with(
                "\n  next: Give the runtime user a directory it can write at audit.path, \
                 or set audit.destination to stdout."
            ),
            "{message}"
        );
        assert!(
            !message.contains(root.path().to_str().unwrap()),
            "{message}"
        );
    }
}
