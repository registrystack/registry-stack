//! The render audit: value-free lines written through the shared platform
//! audit writer. A render writes a `request` entry before the worker starts
//! and a `response` entry carrying the outcome before the document leaves;
//! both fail closed. A refusal decided before any render (validation, 401,
//! 413) is one `response` entry, so the log distinguishes "no attempt" from
//! a refused one. A render whose call ends before its outcome is written, a
//! caller that disconnects included, writes an `unfinished` response, so no
//! request entry stays unpaired. The pairing correlation is drawn by the
//! server for every call; Document Generation carries no `Idempotency-Key` header.
//! The log carries no hash chain or signature.
//!
//! Events carry no data values and no asset bytes: identifiers, versions,
//! hashes, outcomes, caller, trace and correlation ids, and verified call
//! facts without pseudonyms on the request only. A sealed
//! document's entries add the seal id and, on the response, the hashes of
//! what was sealed, the certificate and the timestamp token; never a
//! certificate subject, a signer name or a token.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;

use registry_platform_audit::{
    AuditDestination, AuditEntry, AuditRequest, AuditWriter, CallContextAudit,
    CallContextAuditError,
};
use registry_platform_oidc::call_context::VerifiedCallContext;

use crate::problem::{DocumentGenerationProblem, ProblemKind};

/// Keep the released schema ID so an audit journal can span the upgrade.
pub const AUDIT_SCHEMA: &str = "render.registrystack.org/audit/v1";

#[derive(Clone, Debug)]
pub struct DocumentGenerationAudit {
    writer: AuditWriter,
    /// Entries a write refused, counted for the metrics listener.
    write_failures: Arc<AtomicU64>,
}

/// One value-free audit event. Field set is closed; adding a field is a
/// reviewed change.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentGenerationAuditEvent {
    pub document_id: String,
    pub document_version: u32,
    pub project_version: String,
    pub bundle_hash: String,
    /// "rendered", "sealed", "refused", or "unfinished" for a call that
    /// ended before its outcome; absent on the request entry written before
    /// the render starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<&'static str>,
    /// Problem slug for refusals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The value-free reason a refusal names, when its problem has one: the
    /// failing check of a timestamp exchange.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// `sha256:<hex>` over the rendered PDF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_digest: Option<String>,
    /// `sha256:<hex>` over the canonical request envelope the template read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_digest: Option<String>,
    /// The runtime seal id, on every entry of a call to the seal route that
    /// named a sealable document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_id: Option<String>,
    /// Whether the runtime declares `assuranceProfile: local`: present, `true`, on
    /// every entry naming a test-only seal, and absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub test_only: bool,
    /// `sha256:<hex>` over the first revision, the rendered document a seal
    /// covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_digest: Option<String>,
    /// `sha256:<hex>` over the whole signed file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_file_digest: Option<String>,
    /// `sha256:<hex>` over the seal certificate's DER: its fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_digest: Option<String>,
    /// `sha256:<hex>` over the embedded timestamp token's DER, on a B-T seal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_token_digest: Option<String>,
    /// Verified credential fingerprint (never the token or principal claims).
    pub caller: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub renderer_version: String,
    pub typst_pin: String,
}

impl DocumentGenerationAuditEvent {
    /// The request entry for a render about to start: its identity, with
    /// no outcome yet.
    pub fn started(
        document_id: &str,
        document_version: u32,
        project_version: &str,
        bundle_hash: &str,
        caller: &str,
        correlation_id: Option<&str>,
        trace_id: Option<&str>,
    ) -> Self {
        Self {
            document_id: document_id.to_owned(),
            document_version,
            project_version: project_version.to_owned(),
            bundle_hash: bundle_hash.to_owned(),
            outcome: None,
            problem: None,
            reason: None,
            pdf_digest: None,
            data_digest: None,
            seal_id: None,
            test_only: false,
            document_digest: None,
            signed_file_digest: None,
            certificate_digest: None,
            timestamp_token_digest: None,
            caller: caller.to_owned(),
            correlation_id: correlation_id.map(str::to_owned),
            trace_id: trace_id.map(str::to_owned),
            renderer_version: crate::display_version(),
            typst_pin: crate::TYPST_PIN.to_owned(),
        }
    }

    /// The response entry for a render that failed after it started: the
    /// request entry's identity, refused with `problem`.
    pub fn refused_after_start(self, problem: &DocumentGenerationProblem) -> Self {
        Self {
            outcome: Some("refused"),
            problem: Some(problem.kind.slug().to_owned()),
            reason: problem.reason(),
            ..self
        }
    }

    /// The same event for a call to the seal route naming `seal_id`, a
    /// test-only seal when `test_only`.
    pub fn for_seal(self, seal_id: &str, test_only: bool) -> Self {
        Self {
            seal_id: Some(seal_id.to_owned()),
            test_only,
            ..self
        }
    }

    pub fn refused(
        document_id: &str,
        problem: &DocumentGenerationProblem,
        caller: &str,
        correlation_id: Option<&str>,
        trace_id: Option<&str>,
    ) -> Self {
        Self {
            document_id: document_id.to_owned(),
            document_version: 0,
            project_version: String::new(),
            bundle_hash: String::new(),
            outcome: Some("refused"),
            problem: Some(problem.kind.slug().to_owned()),
            reason: problem.reason(),
            pdf_digest: None,
            data_digest: None,
            seal_id: None,
            test_only: false,
            document_digest: None,
            signed_file_digest: None,
            certificate_digest: None,
            timestamp_token_digest: None,
            caller: caller.to_owned(),
            correlation_id: correlation_id.map(str::to_owned),
            trace_id: trace_id.map(str::to_owned),
            renderer_version: crate::display_version(),
            typst_pin: crate::TYPST_PIN.to_owned(),
        }
    }
}

/// The envelope correlation for one call: a fresh random id the server draws.
pub fn correlation() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Document Generation refuses party calls before projection, leaving only function calls.
/// With no audit key the shared builders omit all identity references.
pub(crate) fn call_context(
    context: &VerifiedCallContext,
) -> Result<CallContextAudit, CallContextAuditError> {
    if context.function.is_none() {
        return Err(CallContextAuditError::InvalidField("function"));
    }
    context.to_audit(None)
}

impl DocumentGenerationAudit {
    /// Open the configured destination. A file destination takes the
    /// single-writer lock and creates an owner-only parent directory.
    pub async fn open(
        destination: AuditDestination,
        posture: registry_platform_config::Posture,
    ) -> Result<Self, DocumentGenerationProblem> {
        let writer = AuditWriter::open(destination, posture)
            .await
            .map_err(|err| {
                DocumentGenerationProblem::new(
                    ProblemKind::AuditFailed,
                    format!(
                        "cannot open audit destination: {}",
                        err.operator_description()
                    ),
                )
            })?;
        Ok(Self::new(writer))
    }

    pub fn new(writer: AuditWriter) -> Self {
        Self {
            writer,
            write_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// How many audit entries could not be written since the process
    /// started. An entry a dropped call hands to a stream destination to
    /// write later is not counted here.
    pub fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }

    fn write_failed(&self, err: impl std::fmt::Display) -> DocumentGenerationProblem {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
        DocumentGenerationProblem::new(ProblemKind::AuditFailed, format!("audit append: {err}"))
    }

    /// Append the request entry and return the handle that owes its
    /// response. It must be accepted before the render starts. A call that
    /// ends before it responds writes `unfinished` as the response.
    pub async fn request(
        &self,
        correlation: &str,
        event: DocumentGenerationAuditEvent,
    ) -> Result<AuditRequest, DocumentGenerationProblem> {
        self.request_with_context(correlation, event, None).await
    }

    /// Document Generation uses the shared projection with no audit key. Keep it off
    /// the event that seal responses and unfinished entries clone.
    pub(crate) async fn request_with_context(
        &self,
        correlation: &str,
        event: DocumentGenerationAuditEvent,
        call_context: Option<&CallContextAudit>,
    ) -> Result<AuditRequest, DocumentGenerationProblem> {
        let unfinished = unfinished(event.clone())?;
        let mut record = record(event)?;
        if let Some(context) = call_context {
            record["callContext"] = serde_json::to_value(context).map_err(serialization_error)?;
        }
        self.writer
            .begin(AUDIT_SCHEMA, correlation, record, unfinished)
            .await
            .map_err(|err| self.write_failed(err))
    }

    /// Append the response entry. It must be accepted before the caller
    /// receives anything but an audit failure.
    pub async fn response(
        &self,
        correlation: &str,
        event: DocumentGenerationAuditEvent,
    ) -> Result<(), DocumentGenerationProblem> {
        let record = record(event)?;
        self.append(AuditEntry::response(AUDIT_SCHEMA, correlation, record))
            .await
    }

    async fn append(&self, entry: AuditEntry) -> Result<(), DocumentGenerationProblem> {
        self.writer
            .append(entry)
            .await
            .map_err(|err| self.write_failed(err))
    }

    /// Wait for the unfinished response entries dropped calls handed to a
    /// stream destination.
    #[cfg(test)]
    pub(crate) fn wait_for_detached_entries(&self) {
        self.writer.wait_for_detached_entries();
    }

    /// Readiness: the destination still accepts entries.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }
}

/// The response a call that ends before its outcome writes: the request
/// entry's identity, with no value only an outcome produces.
fn unfinished(
    event: DocumentGenerationAuditEvent,
) -> Result<serde_json::Value, DocumentGenerationProblem> {
    let mut unfinished = record(DocumentGenerationAuditEvent {
        outcome: Some("unfinished"),
        ..event
    })?;
    if let Some(fields) = unfinished.as_object_mut() {
        for field in [
            "pdfDigest",
            "dataDigest",
            "documentDigest",
            "signedFileDigest",
            "certificateDigest",
            "timestampTokenDigest",
        ] {
            fields.remove(field);
        }
    }
    Ok(unfinished)
}

fn record(
    event: DocumentGenerationAuditEvent,
) -> Result<serde_json::Value, DocumentGenerationProblem> {
    serde_json::to_value(event).map_err(serialization_error)
}

fn serialization_error(err: serde_json::Error) -> DocumentGenerationProblem {
    DocumentGenerationProblem::new(ProblemKind::Internal, format!("audit event: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_audit::{CallContextPerson, FunctionCallMeta, ServiceCallRoles};
    use serde_json::json;

    const CALL: FunctionCallMeta<'static> = FunctionCallMeta {
        call_id: "call-1",
        function: "print-notice",
        declaration_digest:
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    };

    fn started() -> DocumentGenerationAuditEvent {
        DocumentGenerationAuditEvent::started("notice", 2, "1", "bundle-hash", "caller", None, None)
    }

    #[tokio::test]
    async fn a_second_writer_is_told_what_to_stop_and_not_the_configured_path() {
        let directory = tempfile::tempdir().unwrap();
        let destination = AuditDestination::from_settings(
            registry_platform_audit::AuditDestinationKind::File,
            Some(directory.path().join("canary.jsonl")),
            None,
            Some(90),
        )
        .unwrap();
        let posture = registry_platform_config::Posture::Production;
        let _held = DocumentGenerationAudit::open(destination.clone(), posture)
            .await
            .unwrap();
        let refused = DocumentGenerationAudit::open(destination, posture)
            .await
            .expect_err("the writer lock is held");
        assert!(
            refused.detail.contains("stop it before starting this one"),
            "{}",
            refused.detail
        );
        assert!(!refused.detail.contains("canary"), "{}", refused.detail);
    }

    fn audit_sink() -> (DocumentGenerationAudit, tempfile::NamedTempFile) {
        let file = tempfile::NamedTempFile::new().unwrap();
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(file.reopen().unwrap()));
        (DocumentGenerationAudit::new(writer), file)
    }

    #[tokio::test]
    async fn render_entry_without_context_is_byte_identical() {
        let (audit, file) = audit_sink();
        let _request = audit.request("render", started()).await.unwrap();
        let expected = json!({
            "documentId": "notice",
            "documentVersion": 2,
            "projectVersion": "1",
            "bundleHash": "bundle-hash",
            "caller": "caller",
            "rendererVersion": crate::display_version(),
            "typstPin": crate::TYPST_PIN,
        });
        let line = std::fs::read_to_string(file.path()).unwrap();
        assert!(line.contains(&format!(r#""record":{expected}"#)), "{line}");
    }

    #[tokio::test]
    async fn render_request_entry_records_call_context_without_keyed_members() {
        let (audit, file) = audit_sink();
        let context = CallContextAudit::person_function(
            None,
            CALL,
            CallContextPerson {
                sign_in_issuer: "https://issuer.example",
                subject: "private-person",
                sign_in: "staff",
            },
            None,
            Some("printer"),
        )
        .unwrap();
        let _request = audit
            .request_with_context("render", started(), Some(&context))
            .await
            .unwrap();
        let line = std::fs::read_to_string(file.path()).unwrap();
        let entry: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(entry["schema"], "render.registrystack.org/audit/v1");
        assert_eq!(entry["phase"], "request");
        assert_eq!(entry["record"]["caller"], "caller");
        assert_eq!(
            entry["record"]["callContext"],
            json!({
                "callerKind": "person",
                "via": "page",
                "callId": CALL.call_id,
                "function": CALL.function,
                "declarationDigest": CALL.declaration_digest,
                "signIn": "staff",
                "serviceRole": "printer",
            })
        );
    }

    #[tokio::test]
    async fn response_and_unfinished_omit_call_context() {
        let (audit, file) = audit_sink();
        let event = started().for_seal("ministry", false);
        let problem = DocumentGenerationProblem::new(ProblemKind::Internal, "refused");
        let context = CallContextAudit::machine(
            None,
            CALL,
            "private-client",
            ServiceCallRoles {
                caller_role: Some("batch"),
                service_role: Some("printer"),
            },
        )
        .unwrap();
        let sealed = DocumentGenerationAuditEvent {
            outcome: Some("sealed"),
            ..event.clone()
        };
        let refused = event.clone().refused_after_start(&problem);
        for (outcome, response) in [
            ("sealed", Some(sealed)),
            ("refused", Some(refused)),
            ("unfinished", None),
        ] {
            let _request = audit
                .request_with_context(outcome, event.clone(), Some(&context))
                .await
                .unwrap();
            if let Some(response) = response {
                audit.response(outcome, response).await.unwrap();
            }
        }
        audit.wait_for_detached_entries();
        let lines = std::fs::read_to_string(file.path()).unwrap();
        let entries: Vec<serde_json::Value> = lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries.len(), 6);
        for pair in entries.chunks_exact(2) {
            assert_eq!(pair[0]["phase"], "request");
            assert_eq!(
                pair[0]["record"]["callContext"],
                json!({
                    "callerKind": "service",
                    "via": "machine",
                    "callId": CALL.call_id,
                    "function": CALL.function,
                    "declarationDigest": CALL.declaration_digest,
                    "callerRole": "batch",
                    "serviceRole": "printer",
                })
            );
            assert_eq!(pair[1]["phase"], "response");
            assert_eq!(pair[1]["record"]["outcome"], pair[0]["correlation"]);
            assert!(pair[1]["record"].get("callContext").is_none());
        }
    }

    #[test]
    fn a_seal_request_entry_names_its_seal_and_no_response_value() {
        let request = record(started().for_seal("ministry", false)).unwrap();
        assert_eq!(request["sealId"], "ministry");
        for field in [
            "outcome",
            "documentDigest",
            "signedFileDigest",
            "certificateDigest",
            "timestampTokenDigest",
        ] {
            assert!(request.get(field).is_none(), "{field}: {request}");
        }
        assert!(request.get("testOnly").is_none(), "{request}");
        let test_only = record(started().for_seal("ministry", true)).unwrap();
        assert_eq!(test_only["testOnly"], true);
        let plain = record(started()).unwrap();
        assert!(plain.get("sealId").is_none(), "{plain}");
    }

    #[test]
    fn an_unfinished_seal_keeps_its_seal_and_drops_every_response_value() {
        let sealed = DocumentGenerationAuditEvent {
            outcome: Some("sealed"),
            data_digest: Some(format!("sha256:{}", "d".repeat(64))),
            document_digest: Some(format!("sha256:{}", "a".repeat(64))),
            signed_file_digest: Some(format!("sha256:{}", "b".repeat(64))),
            certificate_digest: Some(format!("sha256:{}", "c".repeat(64))),
            timestamp_token_digest: Some(format!("sha256:{}", "e".repeat(64))),
            ..started().for_seal("ministry", false)
        };
        let entry = unfinished(sealed).unwrap();
        assert_eq!(entry["outcome"], "unfinished");
        assert_eq!(entry["sealId"], "ministry");
        for field in [
            "pdfDigest",
            "dataDigest",
            "documentDigest",
            "signedFileDigest",
            "certificateDigest",
            "timestampTokenDigest",
        ] {
            assert!(entry.get(field).is_none(), "{field}: {entry}");
        }
    }

    #[test]
    fn a_seal_refusal_names_its_seal() {
        let problem = DocumentGenerationProblem::new(ProblemKind::SealClientNotAllowed, "refused");
        let entry = record(
            DocumentGenerationAuditEvent::refused("notice", &problem, "caller", None, None)
                .for_seal("ministry", false),
        )
        .unwrap();
        assert_eq!(entry["sealId"], "ministry");
        assert_eq!(entry["problem"], "seal-client-not-allowed");
        assert!(entry.get("callContext").is_none());
    }
}
