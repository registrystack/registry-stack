// SPDX-License-Identifier: Apache-2.0

//! Notifications audit entries and keyed references.

use std::sync::{Arc, OnceLock};

use registry_notifications_core::{CallerIdentity, Recipient};
use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditReferenceHashError, AuditRequest, AuditUnavailable,
    AuditWriter, CallContextAudit, CallContextAuditError,
};
use registry_platform_canonical_json::{canonicalize_json, JcsError};
use registry_platform_httpsec::{TraceContext, TraceId};
use registry_platform_oidc::call_context::VerifiedCallContext;
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

pub const NOTIFICATIONS_AUDIT_SCHEMA: &str = "registry-notifications-audit/v1";
// References must remain comparable with entries written before the product rename.
const PRINCIPAL_PSEUDONYM_CLASS: &str = "messaging-principal-v1";
const RECIPIENT_REFERENCE_CLASS: &str = "messaging-recipient-v1";
const RECIPIENT_LIMIT_CLASS: &str = "messaging-recipient-limit-v1";
const ACTIVATION_REFERENCE_CLASS: &str = "messaging-activation-reference-v1";

tokio::task_local! {
    pub(crate) static REQUEST_AUDIT: HttpRequestAudit;
}

/// The HTTP edge establishes the trace before authentication. Only an
/// authenticated operation can add the minimized context to its request.
pub(crate) struct HttpRequestAudit {
    pub trace: TraceContext,
    pub call_context: OnceLock<Arc<CallContextAudit>>,
}

/// Only these fields cross the task boundary when dispatch cancels a message.
#[derive(Clone, Debug)]
pub(crate) struct RequestAudit {
    trace_id: TraceId,
    call_context: Option<Arc<CallContextAudit>>,
}

impl RequestAudit {
    pub(crate) fn current() -> Option<Self> {
        REQUEST_AUDIT
            .try_with(|request| Self {
                trace_id: request.trace.trace_id.clone(),
                call_context: request.call_context.get().cloned(),
            })
            .ok()
    }

    pub(crate) fn add_to(&self, record: &mut Value) {
        record["traceId"] = json!(self.trace_id);
        if let Some(context) = self.call_context.as_deref() {
            record["callContext"] = json!(context);
        }
    }
}

#[derive(Debug, Error)]
pub enum PseudonymError {
    #[error("the principal could not be written canonically: {0}")]
    Canonical(#[from] JcsError),
    #[error("the canonical principal is not UTF-8")]
    Encoding,
    #[error(transparent)]
    Hash(#[from] AuditReferenceHashError),
}

/// One process's destination and the key used only for minimized references.
#[derive(Clone)]
pub struct NotificationsAudit {
    writer: AuditWriter,
    keys: AuditKeyHasher,
}

impl std::fmt::Debug for NotificationsAudit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NotificationsAudit")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

impl NotificationsAudit {
    #[must_use]
    pub fn new(writer: AuditWriter, keys: AuditKeyHasher) -> Self {
        Self { writer, keys }
    }

    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    pub async fn append(&self, entry: AuditEntry) -> Result<(), AuditUnavailable> {
        self.writer.append(entry).await
    }

    /// Begin one audited invocation with a fresh correlation. A dropped guard
    /// records the same event with the `unfinished` outcome while possible.
    pub async fn begin(&self, mut record: Value) -> Result<AuditRequest, AuditUnavailable> {
        if let Some(request) = RequestAudit::current() {
            request.add_to(&mut record);
        }
        let event = record
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("notifications.operation")
            .to_owned();
        self.writer
            .begin(
                NOTIFICATIONS_AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                record,
                json!({"event": event, "outcome": "unfinished"}),
            )
            .await
    }

    pub async fn append_background(&self, record: Value) -> Result<(), AuditUnavailable> {
        self.append(AuditEntry::response(
            NOTIFICATIONS_AUDIT_SCHEMA,
            Uuid::new_v4().to_string(),
            record,
        ))
        .await
    }

    #[cfg(test)]
    pub(crate) fn wait_for_detached_entries(&self) {
        self.writer.wait_for_detached_entries();
    }

    /// Party calls have already been refused, so only function calls remain.
    pub(crate) fn call_context(
        &self,
        context: &VerifiedCallContext,
    ) -> Result<CallContextAudit, CallContextAuditError> {
        if context.function.is_none() {
            return Err(CallContextAuditError::InvalidField("function"));
        }
        context.to_audit(Some(&self.keys))
    }

    pub fn principal_pseudonym(&self, identity: &CallerIdentity) -> Result<String, PseudonymError> {
        let canonical = canonicalize_json(&Value::from(vec![
            identity.issuer.as_str(),
            identity.subject.as_str(),
        ]))?;
        let canonical = std::str::from_utf8(&canonical).map_err(|_| PseudonymError::Encoding)?;
        Ok(self
            .keys
            .audit_reference_hash(PRINCIPAL_PSEUDONYM_CLASS, "", canonical)?)
    }

    pub fn recipient_reference(
        &self,
        recipient: &Recipient,
    ) -> Result<String, AuditReferenceHashError> {
        self.keys.audit_reference_hash(
            RECIPIENT_REFERENCE_CLASS,
            recipient.channel().as_str(),
            &normalized(recipient),
        )
    }

    /// The name under which the store counts the messages of one access
    /// profile to one address with one template, whatever its version.
    /// Messages without a template share a name. It is keyed, so a reader of
    /// the store cannot test guesses about the address, and it matches neither
    /// the reference in the audit journal nor the one of another profile.
    pub fn recipient_limit_reference(
        &self,
        access_profile: &str,
        template: Option<&str>,
        recipient: &Recipient,
    ) -> Result<String, AuditReferenceHashError> {
        // No id contains a colon, so two scopes never look alike.
        let channel = recipient.channel().as_str();
        let template = template.unwrap_or_default();
        self.keys.audit_reference_hash(
            RECIPIENT_LIMIT_CLASS,
            &format!("{access_profile}:{channel}:{template}"),
            &normalized(recipient),
        )
    }

    pub fn activation_reference(
        &self,
        activation_id: Uuid,
        reference: &str,
    ) -> Result<String, AuditReferenceHashError> {
        self.keys.audit_reference_hash(
            ACTIVATION_REFERENCE_CLASS,
            &activation_id.to_string(),
            reference,
        )
    }
}

/// One spelling for each address: the case of an email address does not count.
fn normalized(recipient: &Recipient) -> String {
    match recipient {
        Recipient::Email(address) => address.to_ascii_lowercase(),
        Recipient::Phone(number) => number.clone(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    pub(crate) struct MemorySink {
        bytes: Arc<Mutex<Vec<u8>>>,
        pub(crate) refuse: Arc<AtomicBool>,
        writes: Arc<AtomicUsize>,
        refuse_after: Arc<Mutex<Option<usize>>>,
    }

    impl MemorySink {
        pub(crate) fn entries(&self) -> Vec<Value> {
            String::from_utf8(self.bytes.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect()
        }

        pub(crate) fn records(&self) -> Vec<Value> {
            self.entries()
                .into_iter()
                .filter(|entry| entry["phase"] == "response")
                .map(|entry| entry["record"].clone())
                .collect()
        }

        pub(crate) fn refuse_after(&self, accepted_writes: usize) {
            *self.refuse_after.lock().unwrap() = Some(accepted_writes);
        }
    }

    impl Write for MemorySink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let write = self.writes.fetch_add(1, Ordering::SeqCst);
            if self.refuse.load(Ordering::SeqCst)
                || self
                    .refuse_after
                    .lock()
                    .unwrap()
                    .is_some_and(|accepted| write >= accepted)
            {
                return Err(io::Error::other("the test audit sink refused the write"));
            }
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn memory_journal() -> (Arc<MemorySink>, NotificationsAudit) {
        journal_with_keys(AuditKeyHasher::unkeyed_dev_only())
    }

    pub(crate) fn journal_with_keys(keys: AuditKeyHasher) -> (Arc<MemorySink>, NotificationsAudit) {
        let sink = Arc::new(MemorySink::default());
        let writer = AuditWriter::from_line_sink(
            Box::new((*sink).clone()),
            registry_platform_config::Posture::Production,
        );
        (sink, NotificationsAudit::new(writer, keys))
    }

    pub(crate) fn test_audit_keys() -> AuditKeyHasher {
        registry_platform_audit::AuditProfile::production_from_secret_bytes(
            zeroize::Zeroizing::new(vec![7u8; 32]),
        )
        .unwrap()
        .key_hasher()
    }

    #[test]
    fn a_pseudonym_hashes_the_same_bytes_for_every_identity() {
        let (_, audit) = journal_with_keys(test_audit_keys());
        let identity = CallerIdentity {
            issuer: "https://identity.example.test".to_owned(),
            subject: "subject-1".to_owned(),
        };
        assert_eq!(
            audit.principal_pseudonym(&identity).unwrap(),
            "hmac-sha256:19a895369f72bc0bdbb87af912bc8ddbbb71e033f88db2703d3dd1d5dad58b9a"
        );
    }

    #[tokio::test]
    async fn only_the_http_request_gets_a_trace_when_no_context_was_verified() {
        let (sink, audit) = memory_journal();
        let trace = TraceContext::server_created();
        let request = HttpRequestAudit {
            trace: trace.clone(),
            call_context: OnceLock::new(),
        };
        let record = json!({"event": "notifications.receipt.requested"});
        let mut receipt = REQUEST_AUDIT
            .scope(request, audit.begin(record.clone()))
            .await
            .unwrap();
        receipt.respond(record.clone()).await.unwrap();
        let mut background = audit.begin(record.clone()).await.unwrap();
        background.respond(record.clone()).await.unwrap();
        let entries = sink.entries();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0]["record"],
            json!({
                "event": "notifications.receipt.requested",
                "traceId": trace.trace_id,
            })
        );
        for entry in &entries[1..] {
            assert_eq!(entry["record"], record);
        }
    }
}
