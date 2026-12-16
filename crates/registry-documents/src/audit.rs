// SPDX-License-Identifier: Apache-2.0

//! The Document Store audit journal: one request entry before an audited
//! operation acts and one response entry with its outcome after, through
//! `registry-platform-audit`. The bearer actor's keyed reference binds the
//! issuer, subject, and actor kind. Only the request entry can also carry a
//! verified page or function call's `callContext`. Its person and client pseudonyms
//! use the shared call-context classes under the journal's audit key.
//! Neither reference scheme records raw caller identifiers.

use registry_documents_core::ActorKind;
use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditReferenceHashError, AuditRequest, AuditUnavailable,
    AuditWriter, CallContextAudit, CallContextAuditError,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_oidc::call_context::VerifiedCallContext;
use registry_platform_oidc::mandate::Mandate;
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

/// The schema every Document Store audit entry carries.
pub const DOCUMENTS_AUDIT_SCHEMA: &str = "registry-documents-audit/v1";

/// The audited events.
pub const UPLOAD_RESERVATION_EVENT: &str = "documents.upload-reservation";
pub const UPLOAD_CONTENT_EVENT: &str = "documents.upload-content";
pub const CONTENT_DOWNLOAD_EVENT: &str = "documents.content-download";
pub const DOCUMENT_LIST_EVENT: &str = "documents.document-list";
pub const DOCUMENT_READ_EVENT: &str = "documents.document-read";
pub const CONTENT_VERIFICATION_EVENT: &str = "documents.content-verification";
pub const GRANT_ISSUE_EVENT: &str = "documents.grant-issue";
pub const GRANT_REVOKE_EVENT: &str = "documents.grant-revoke";
pub const PACKAGE_ACTIVATION_EVENT: &str = "documents.package-activation";
pub const ERASURE_REQUEST_EVENT: &str = "documents.erasure-request";
pub const ERASURE_EVENT: &str = "documents.erasure";
pub const UPLOAD_EXPIRY_EVENT: &str = "documents.upload-expiry";
pub const ORPHAN_ERASURE_EVENT: &str = "documents.orphan-erasure";
pub const HOOK_DELIVERY_EVENT: &str = "documents.hook-delivery";
pub const OPERATOR_ACTION_EVENT: &str = "documents.operator-action";

const ACTOR_REFERENCE_CLASS: &str = "documents-actor-v1";
const MEMBERSHIP_REFERENCE_CLASS: &str = "documents-membership-v1";
const ACTIVATION_REFERENCE_CLASS: &str = "documents-activation-reference-v1";

/// The actor reference could not be computed.
#[derive(Debug, Error)]
pub enum ActorReferenceError {
    #[error("the actor could not be written canonically")]
    Canonical,
    #[error(transparent)]
    Hash(#[from] AuditReferenceHashError),
}

/// One process's audit destination and the key its references are made
/// with.
#[derive(Clone)]
pub struct DocumentsAudit {
    writer: AuditWriter,
    keys: AuditKeyHasher,
    /// The entries a suite makes the destination refuse, and the writer
    /// that refuses them, so it can fail one entry and accept the rest.
    #[cfg(feature = "postgres-test")]
    refused: Option<(RefusedEntry, AuditWriter)>,
}

/// Whether a suite's journal refuses an entry with this record.
#[cfg(feature = "postgres-test")]
type RefusedEntry = fn(&Value) -> bool;

impl std::fmt::Debug for DocumentsAudit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DocumentsAudit")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

impl DocumentsAudit {
    #[must_use]
    pub fn new(writer: AuditWriter, keys: AuditKeyHasher) -> Self {
        Self {
            writer,
            keys,
            #[cfg(feature = "postgres-test")]
            refused: None,
        }
    }

    /// This journal refusing, as a failed destination would, every entry
    /// whose record `refused` matches, and writing every other entry as
    /// before.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn refusing(mut self, refused: RefusedEntry) -> Self {
        struct Refusing;
        impl std::io::Write for Refusing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the audit destination refuses"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("the audit destination refuses"))
            }
        }
        let refusing = AuditWriter::from_line_sink_without_posture(Box::new(Refusing));
        self.refused = Some((refused, refusing));
        self
    }

    /// The writer that takes an entry with `record`.
    #[cfg_attr(not(feature = "postgres-test"), allow(unused_variables))]
    fn writer_for(&self, record: &Value) -> &AuditWriter {
        #[cfg(feature = "postgres-test")]
        if let Some((refused, refusing)) = &self.refused {
            if refused(record) {
                return refusing;
            }
        }
        &self.writer
    }

    /// Write the request entry of one audited invocation under a fresh
    /// correlation. A guard dropped before it is finished records the same
    /// event with the `unfinished` outcome.
    pub async fn begin(
        &self,
        event: &str,
        record: Value,
    ) -> Result<AuditRequest, AuditUnavailable> {
        self.begin_with_context(event, record, None).await
    }

    pub(crate) async fn begin_with_context(
        &self,
        event: &str,
        mut record: Value,
        context: Option<&CallContextAudit>,
    ) -> Result<AuditRequest, AuditUnavailable> {
        if let Some(context) = context {
            record["callContext"] = json!(context);
        }
        self.writer
            .begin(
                DOCUMENTS_AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                record,
                json!({"event": event, "outcome": "unfinished"}),
            )
            .await
    }

    /// A page choosing a party has no function declaration. A function
    /// acting for a person can carry the same verified selection.
    pub(crate) fn call_context(
        &self,
        context: &VerifiedCallContext,
    ) -> Result<CallContextAudit, CallContextAuditError> {
        if context.acting_for.is_some() && matches!(self.keys, AuditKeyHasher::UnkeyedDevOnly) {
            return Err(CallContextAuditError::UnkeyedHasher);
        }
        context.to_audit(Some(&self.keys))
    }

    /// A mandate record id is meaningful only in the register that issued it.
    pub(crate) fn membership(
        &self,
        register: &str,
        mandate: &Mandate,
    ) -> Result<Value, AuditReferenceHashError> {
        let reference = self.keys.audit_reference_hash(
            MEMBERSHIP_REFERENCE_CLASS,
            register,
            &mandate.record_id.to_string(),
        )?;
        let mut membership = json!({
            "recordType": mandate.source.as_str(),
            "recordReference": reference,
            "recordRevision": mandate.revision,
        });
        if let Some(age) = mandate.copy_age_seconds {
            membership["copyAgeSeconds"] = json!(age);
        }
        Ok(membership)
    }

    /// Write one request entry under `correlation`.
    pub async fn request(&self, correlation: &str, record: Value) -> Result<(), AuditUnavailable> {
        self.writer_for(&record)
            .append(AuditEntry::request(
                DOCUMENTS_AUDIT_SCHEMA,
                correlation.to_owned(),
                record,
            ))
            .await
    }

    /// Whether the destination can take an entry now: the file is still the
    /// one this process opened, or the stream has not failed or stalled.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Write one entry another component built whole, such as a hook
    /// delivery attempt's entry from the shared delivery worker.
    pub async fn append(&self, entry: AuditEntry) -> Result<(), AuditUnavailable> {
        self.writer_for(entry.record()).append(entry).await
    }

    /// Write one response entry under `correlation`.
    pub async fn response(&self, correlation: &str, record: Value) -> Result<(), AuditUnavailable> {
        self.writer_for(&record)
            .append(AuditEntry::response(
                DOCUMENTS_AUDIT_SCHEMA,
                correlation.to_owned(),
                record,
            ))
            .await
    }

    /// The keyed reference of a caller: the same issuer, subject, and actor
    /// kind always give the same reference under one audit key, a human and
    /// a service sharing an issuer and subject get different references, and
    /// the reference reveals neither identifier.
    pub fn actor_reference(
        &self,
        issuer: &str,
        subject: &str,
        kind: ActorKind,
    ) -> Result<String, ActorReferenceError> {
        let canonical = canonicalize_json(&Value::from(vec![issuer, subject, kind.as_str()]))
            .map_err(|_| ActorReferenceError::Canonical)?;
        let canonical =
            std::str::from_utf8(&canonical).map_err(|_| ActorReferenceError::Canonical)?;
        Ok(self
            .keys
            .audit_reference_hash(ACTOR_REFERENCE_CLASS, "", canonical)?)
    }

    /// The keyed reference of an operator's change reference, bound to the
    /// activation it was given for: the ledger and the journal carry the
    /// reference, never the text.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::{context_headers, context_keys, AUDIENCE, PARTNER_ISSUER};
    use registry_platform_audit::AuditProfile;
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextFunction, CallContextService,
        CallContextSigningInput, RunCorrelation, TXN_TOKEN_HEADER,
    };

    fn audit() -> DocumentsAudit {
        let profile =
            AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![7u8; 32]))
                .unwrap();
        DocumentsAudit::new(
            AuditWriter::from_line_sink(
                Box::new(std::io::sink()),
                registry_platform_config::Posture::Production,
            ),
            profile.key_hasher(),
        )
    }

    #[tokio::test]
    async fn upload_reservation_records_verified_context_only_on_the_request() {
        let (signer, verifier) = context_keys();
        let bearer = "bearer-canary";
        let headers = context_headers(&signer, AUDIENCE, bearer, Some("issuer"), None).await;
        let verified = verifier
            .verify_optional_header(&headers, AUDIENCE, bearer)
            .unwrap()
            .unwrap();
        let journal = tempfile::NamedTempFile::new().unwrap();
        let mut audit = audit();
        audit.writer =
            AuditWriter::from_line_sink_without_posture(Box::new(journal.reopen().unwrap()));
        let event = UPLOAD_RESERVATION_EVENT;
        let record = json!({"event": event, "length": 123});
        let response = json!({"event": event, "outcome": "reserved"});
        let context = audit.call_context(&verified).unwrap();
        let begin = |context| audit.begin_with_context(event, record.clone(), context);
        let request = begin(Some(&context)).await.unwrap();
        request.finish(response.clone()).await.unwrap();
        drop(begin(Some(&context)).await.unwrap());
        audit.writer.wait_for_detached_entries();
        // A later operation on the same journal has no call context.
        let request = begin(None).await.unwrap();
        request.finish(response.clone()).await.unwrap();

        let lines = std::fs::read_to_string(journal.path()).unwrap();
        for raw in [
            bearer,
            PARTNER_ISSUER,
            "partner-reader",
            headers[TXN_TOKEN_HEADER].to_str().unwrap(),
        ] {
            assert!(
                !lines.contains(raw),
                "raw credentials or identity in the journal"
            );
        }
        let entries = lines
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[1]["record"], response);
        assert_eq!(
            entries[3]["record"],
            json!({"event": event, "outcome": "unfinished"})
        );
        assert_eq!(entries[4]["record"], record);
        assert_eq!(entries[5]["record"], response);
        assert!(lines
            .lines()
            .nth(4)
            .unwrap()
            .contains(&format!(r#""record":{record}"#)));
        let mut expected = record;
        expected["callContext"] = json!({
            "callerKind": "person",
            "via": "page",
            "callId": verified.call_id,
            "function": "read-letter",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "signIn": "partner",
            "serviceRole": "issuer",
            "principalPseudonym": registry_platform_audit::derive_principal_pseudonym(
                &audit.keys, PARTNER_ISSUER, "partner-reader"
            ).unwrap(),
        });
        for index in [0, 2] {
            assert_eq!(entries[index]["phase"], "request");
            assert_eq!(entries[index]["record"], expected);
        }
    }

    #[tokio::test]
    async fn a_represented_call_requires_a_keyed_party_reference() {
        let (signer, verifier) = context_keys();
        let selection = ActingForContext {
            register: "urn:people".into(),
            party: Uuid::new_v4().to_string(),
        };
        let headers =
            context_headers(&signer, AUDIENCE, "bearer", None, Some(selection.clone())).await;
        let verified = verifier
            .verify_optional_header(&headers, AUDIENCE, "bearer")
            .unwrap()
            .unwrap();
        let audit = audit();
        let record = json!(audit.call_context(&verified).unwrap());
        assert_eq!(record["actingForRegister"], selection.register);
        assert_eq!(
            record["actingForReference"],
            registry_platform_audit::derive_acting_for_reference(
                &audit.keys,
                &selection.register,
                &selection.party,
            )
            .unwrap()
        );
        let unkeyed = DocumentsAudit::new(audit.writer, AuditKeyHasher::unkeyed_dev_only());
        assert_eq!(
            unkeyed.call_context(&verified),
            Err(CallContextAuditError::UnkeyedHasher)
        );
    }

    #[tokio::test]
    async fn service_context_records_the_trigger_and_only_a_keyed_client_reference() {
        let audit = audit();
        let unkeyed = DocumentsAudit::new(audit.writer.clone(), AuditKeyHasher::unkeyed_dev_only());
        let (signer, verifier) = context_keys();
        let client = "client-canary";
        let run = RunCorrelation {
            id: "run-1".into(),
            step: "reserve".into(),
            attempt: 2,
        };
        let role = Some("runner".to_owned());
        let calls = [
            CallContextService::Machine {
                client: client.into(),
                caller_role: role.clone(),
            },
            CallContextService::Coordinator {
                client: client.into(),
                caller_role: role.clone(),
                run: run.clone(),
            },
            CallContextService::Schedule {
                client: client.into(),
                caller_role: role.clone(),
                run: run.clone(),
                schedule: None,
            },
            CallContextService::QueuedWebhook {
                client: client.into(),
                caller_role: role,
                run,
                event_id: "queued".into(),
            },
            CallContextService::InlineWebhook {
                subject: client.into(),
                event_id: "inline".into(),
            },
        ];
        for service in calls {
            let input = CallContextSigningInput {
                call_id: "0123456789abcdef0123456789abcdef".into(),
                audience: AUDIENCE.into(),
                call: CallContextCall::ServiceFunction {
                    service,
                    function: CallContextFunction {
                        function: "reserve".into(),
                        service: "portal".into(),
                        declaration_digest: format!("sha256:{}", "a".repeat(64)),
                    },
                    service_role: Some("issuer".into()),
                },
            };
            let signed = signer.sign(&input, "bearer", 60).await.unwrap();
            let verified = verifier
                .verify_token(signed.as_str(), AUDIENCE, "bearer")
                .unwrap();
            let service = verified.service().unwrap();
            let mut record = json!(audit.call_context(&verified).unwrap());
            assert!(!record.to_string().contains(client));
            assert_eq!(record["callerKind"], "service");
            assert_eq!(record["via"], service.via.as_str());
            assert_eq!(record["serviceRole"], "issuer");
            assert_eq!(
                record["callerRole"].as_str(),
                service.caller_role.as_deref()
            );
            assert_eq!(
                record["webhookEventId"].as_str(),
                service.webhook.as_ref().map(|hook| hook.event_id.as_str())
            );
            if let Some(run) = &service.run {
                assert_eq!(record["runId"], run.id);
                assert_eq!(record["runStep"], run.step);
                assert_eq!(record["runAttempt"], run.attempt);
            } else {
                assert!(record.get("runId").is_none());
            }
            let pseudonym =
                registry_platform_audit::derive_client_pseudonym(&audit.keys, client).unwrap();
            assert_eq!(
                record.as_object_mut().unwrap().remove("clientPseudonym"),
                Some(Value::String(pseudonym))
            );
            assert_eq!(json!(unkeyed.call_context(&verified).unwrap()), record);
        }
    }

    #[test]
    fn an_actor_reference_is_stable_and_reveals_no_identifier() {
        let audit = audit();
        let issuer = "https://identity.example.test";
        let first = audit
            .actor_reference(issuer, "custodian-1", ActorKind::Service)
            .unwrap();
        assert_eq!(
            first,
            audit
                .actor_reference(issuer, "custodian-1", ActorKind::Service)
                .unwrap()
        );
        assert_ne!(
            first,
            audit
                .actor_reference(issuer, "custodian-2", ActorKind::Service)
                .unwrap()
        );
        assert!(!first.contains("custodian-1"));
        assert!(!first.contains("identity.example.test"));
    }

    #[test]
    fn an_actor_reference_tells_a_human_from_a_service_with_the_same_subject() {
        let audit = audit();
        let issuer = "https://identity.example.test";
        assert_ne!(
            audit
                .actor_reference(issuer, "shared-subject", ActorKind::Human)
                .unwrap(),
            audit
                .actor_reference(issuer, "shared-subject", ActorKind::Service)
                .unwrap()
        );
    }

    #[test]
    fn an_activation_reference_is_bound_to_its_activation_and_hides_the_text() {
        let audit = audit();
        let activation = Uuid::new_v4();
        let first = audit.activation_reference(activation, "CHG-1042").unwrap();
        assert_eq!(
            first,
            audit.activation_reference(activation, "CHG-1042").unwrap()
        );
        assert_ne!(
            first,
            audit
                .activation_reference(Uuid::new_v4(), "CHG-1042")
                .unwrap()
        );
        assert!(!first.contains("CHG-1042"));
    }
}
