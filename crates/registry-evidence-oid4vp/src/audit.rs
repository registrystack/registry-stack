//! Durable audit of session creation, request-object fetches, wallet
//! responses, and Evidence reads.
//!
//! An entry names the policy, a pseudonym of the creating client and subject,
//! and the session's digest. It never carries the session reference, the
//! request id, the nonce, the `state`, or any key: the journal joins entries by
//! a digest that cannot be turned back into a handle on the exchange.

use registry_platform_audit::{
    AuditDestination, AuditError, AuditKeyHasher, AuditProfile, AuditRequest, AuditUnavailable,
    AuditWriter,
};
use registry_platform_httpsec::TraceId;
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::session::Principal;

/// The schema carried by every audit entry of this service.
pub const OID4VP_AUDIT_SCHEMA: &str = "registry-evidence-oid4vp-audit/v1";

const CLIENT_CLASS: &str = "evidence-oid4vp-session-client-v1";
const SUBJECT_CLASS: &str = "evidence-oid4vp-session-subject-v1";

/// An audit profile or destination refused startup or an entry.
#[derive(Debug, Error)]
pub enum AuditFailure {
    #[error("the audit hash key cannot be used: {0}")]
    Key(#[from] AuditError),
    /// Why the writer could not open the destination, without its path.
    #[error("{0}")]
    Destination(String),
    #[error("the audit destination did not accept the entry")]
    Unavailable(#[from] AuditUnavailable),
    #[error("the audit identity could not be pseudonymized")]
    InvalidIdentity,
}

/// The process-wide audit destination and identifier hasher.
#[derive(Clone, Debug)]
pub struct SessionAudit {
    writer: AuditWriter,
    key_hasher: AuditKeyHasher,
}

impl SessionAudit {
    /// Resolve the pseudonym key and open the destination before serving.
    pub async fn initialize(
        destination: AuditDestination,
        master_secret: Zeroizing<Vec<u8>>,
        posture: registry_platform_config::Posture,
    ) -> Result<Self, AuditFailure> {
        let profile = AuditProfile::production_from_secret_bytes(master_secret)?;
        let writer = AuditWriter::open(destination, posture)
            .await
            .map_err(|error| AuditFailure::Destination(error.operator_description()))?;
        Ok(Self {
            writer,
            key_hasher: profile.key_hasher(),
        })
    }

    /// Build over an already-open writer for focused tests.
    pub fn with_writer(writer: AuditWriter, master_secret: Vec<u8>) -> Result<Self, AuditFailure> {
        let profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(master_secret))?;
        Ok(Self {
            writer,
            key_hasher: profile.key_hasher(),
        })
    }

    /// Report whether the required audit destination can accept entries.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Begin a session creation before the session is released to the caller.
    pub async fn begin_session_creation(
        &self,
        audit_ref: &str,
        policy_id: &str,
        principal: &Principal,
        qualify_by_issuer: bool,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        let mut extra = Map::new();
        let scope = if qualify_by_issuer {
            principal.issuer.as_str()
        } else {
            ""
        };
        if let Some(client) = principal.client.as_deref() {
            extra.insert(
                "clientPseudonym".to_owned(),
                Value::from(self.pseudonym(CLIENT_CLASS, scope, client)?),
            );
        }
        if let Some(subject) = principal.subject.as_deref() {
            extra.insert(
                "subjectPseudonym".to_owned(),
                Value::from(self.pseudonym(SUBJECT_CLASS, scope, subject)?),
            );
        }
        self.begin_plain(
            "session_creation",
            audit_ref,
            Some(policy_id),
            None,
            extra,
            trace_id,
        )
        .await
    }

    /// Begin serving a request object before it is signed or released.
    pub async fn begin_request_fetch(
        &self,
        audit_ref: &str,
        policy_id: &str,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        self.begin_plain(
            "request_fetch",
            audit_ref,
            Some(policy_id),
            None,
            Map::new(),
            trace_id,
        )
        .await
    }

    /// Begin accepting a wallet's presentation. The presentation itself is
    /// never part of the entry.
    pub async fn begin_response_acceptance(
        &self,
        audit_ref: &str,
        policy_id: &str,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        self.begin_plain(
            "response_acceptance",
            audit_ref,
            Some(policy_id),
            None,
            Map::new(),
            trace_id,
        )
        .await
    }

    /// Begin recording a wallet's error. `category` is from the closed
    /// [`crate::session::FailureCategory`] set.
    pub async fn begin_wallet_error(
        &self,
        audit_ref: &str,
        policy_id: &str,
        category: &'static str,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        self.begin_plain(
            "wallet_error",
            audit_ref,
            Some(policy_id),
            Some(category),
            Map::new(),
            trace_id,
        )
        .await
    }

    /// Record a refused wallet response of a known session.
    pub async fn record_response_refusal(
        &self,
        audit_ref: &str,
        policy_id: &str,
        category: &'static str,
        trace_id: Option<&TraceId>,
    ) -> Result<(), AuditFailure> {
        self.begin_plain(
            "response_refusal",
            audit_ref,
            Some(policy_id),
            None,
            Map::new(),
            trace_id,
        )
        .await?
        .finish(category)
        .await
    }

    /// Begin an Evidence read before the result is released. `policy_id` is
    /// absent when the reference names no session; `audit_ref` is then the
    /// digest of whatever reference the caller sent.
    pub async fn begin_evidence_read(
        &self,
        audit_ref: &str,
        policy_id: Option<&str>,
        reader: &Principal,
        qualify_by_issuer: bool,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        let mut extra = Map::new();
        let scope = if qualify_by_issuer {
            reader.issuer.as_str()
        } else {
            ""
        };
        if let Some(client) = reader.client.as_deref() {
            extra.insert(
                "clientPseudonym".to_owned(),
                Value::from(self.pseudonym(CLIENT_CLASS, scope, client)?),
            );
        }
        self.begin_plain("evidence_read", audit_ref, policy_id, None, extra, trace_id)
            .await
    }

    async fn begin_plain(
        &self,
        operation: &'static str,
        audit_ref: &str,
        policy_id: Option<&str>,
        category: Option<&'static str>,
        mut record: Map<String, Value>,
        trace_id: Option<&TraceId>,
    ) -> Result<Pending, AuditFailure> {
        record.extend([
            ("operation".to_owned(), Value::from(operation)),
            ("outcome".to_owned(), Value::from("attempted")),
        ]);
        if let Some(policy_id) = policy_id {
            record.insert("policy".to_owned(), Value::from(policy_id));
        }
        if let Some(category) = category {
            record.insert("category".to_owned(), Value::from(category));
        }
        if let Some(trace_id) = trace_id {
            record.insert("traceId".to_owned(), Value::from(trace_id.as_str()));
        }
        let request = self
            .writer
            .begin(
                OID4VP_AUDIT_SCHEMA,
                audit_ref,
                Value::Object(record),
                outcome_record(operation, "unfinished", trace_id),
            )
            .await?;
        Ok(Pending {
            request,
            operation,
            trace_id: trace_id.cloned(),
        })
    }

    fn pseudonym(&self, class: &str, scope: &str, value: &str) -> Result<String, AuditFailure> {
        self.key_hasher
            .audit_reference_hash(class, scope, value)
            .map_err(|_| AuditFailure::InvalidIdentity)
    }
}

fn outcome_record(
    operation: &'static str,
    outcome: &'static str,
    trace_id: Option<&TraceId>,
) -> Value {
    let mut record = Map::from_iter([
        ("operation".to_owned(), Value::from(operation)),
        ("outcome".to_owned(), Value::from(outcome)),
    ]);
    if let Some(trace_id) = trace_id {
        record.insert("traceId".to_owned(), Value::from(trace_id.as_str()));
    }
    Value::Object(record)
}

/// An operation whose terminal outcome is still owed. Dropping it records
/// `unfinished`, which covers timeout, cancellation, and early return.
pub struct Pending {
    request: AuditRequest,
    operation: &'static str,
    trace_id: Option<TraceId>,
}

impl Pending {
    /// Record the terminal outcome.
    pub async fn finish(mut self, outcome: &'static str) -> Result<(), AuditFailure> {
        self.request
            .respond(outcome_record(
                self.operation,
                outcome,
                self.trace_id.as_ref(),
            ))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_audit::AuditDestinationKind;
    use registry_platform_config::Posture;

    #[tokio::test]
    async fn a_second_writer_is_told_what_to_stop_and_not_the_configured_path() {
        let directory = tempfile::tempdir().unwrap();
        let destination = AuditDestination::from_settings(
            AuditDestinationKind::File,
            Some(directory.path().join("canary.jsonl")),
            None,
            Some(90),
        )
        .unwrap();
        let open = || {
            SessionAudit::initialize(
                destination.clone(),
                Zeroizing::new(vec![7; 48]),
                Posture::Production,
            )
        };
        let _held = open().await.unwrap();
        let refused = open().await.unwrap_err().to_string();
        assert!(
            refused.contains("stop it before starting this one"),
            "{refused}"
        );
        assert!(!refused.contains("canary"), "{refused}");
    }

    #[tokio::test]
    async fn caller_pseudonyms_keep_the_single_issuer_bytes_and_separate_two_issuers() {
        let directory = tempfile::tempdir().unwrap();
        let journal = directory.path().join("audit.jsonl");
        let destination = AuditDestination::from_settings(
            AuditDestinationKind::File,
            Some(journal.clone()),
            None,
            Some(90),
        )
        .unwrap();
        let secret = vec![7; 48];
        let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(secret.clone()))
            .unwrap()
            .key_hasher();
        let audit =
            SessionAudit::initialize(destination, Zeroizing::new(secret), Posture::Production)
                .await
                .unwrap();
        for (index, (issuer, qualify)) in [
            ("https://issuer-a.invalid", false),
            ("https://issuer-a.invalid", true),
            ("https://issuer-b.invalid", true),
        ]
        .into_iter()
        .enumerate()
        {
            let principal = Principal {
                issuer: issuer.to_owned(),
                subject: Some("person".to_owned()),
                client: Some("client".to_owned()),
            };
            audit
                .begin_session_creation(
                    &format!("session-{index}"),
                    "policy",
                    &principal,
                    qualify,
                    None,
                )
                .await
                .unwrap()
                .finish("created")
                .await
                .unwrap();
            audit
                .begin_evidence_read(
                    &format!("read-{index}"),
                    Some("policy"),
                    &principal,
                    qualify,
                    None,
                )
                .await
                .unwrap()
                .finish("released")
                .await
                .unwrap();
        }
        let text = std::fs::read_to_string(journal).unwrap();
        let all_entries: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for entry in &all_entries {
            assert!(entry["record"].get("traceId").is_none());
        }
        let records: Vec<Value> = all_entries
            .into_iter()
            .filter(|entry: &Value| entry["record"]["clientPseudonym"].is_string())
            .collect();
        assert_eq!(records.len(), 6);
        for (records, scope) in records.chunks_exact(2).zip([
            "",
            "https://issuer-a.invalid",
            "https://issuer-b.invalid",
        ]) {
            let client = hasher
                .audit_reference_hash(CLIENT_CLASS, scope, "client")
                .unwrap();
            let subject = hasher
                .audit_reference_hash(SUBJECT_CLASS, scope, "person")
                .unwrap();
            assert_eq!(records[0]["record"]["clientPseudonym"], client);
            assert_eq!(records[0]["record"]["subjectPseudonym"], subject);
            assert_eq!(records[1]["record"]["clientPseudonym"], client);
        }
    }

    #[tokio::test]
    async fn trace_id_is_optional_and_carried_on_completed_and_unfinished_pairs() {
        let directory = tempfile::tempdir().unwrap();
        let journal = directory.path().join("audit.jsonl");
        let destination = AuditDestination::from_settings(
            AuditDestinationKind::File,
            Some(journal.clone()),
            None,
            Some(90),
        )
        .unwrap();
        let writer = AuditWriter::open(destination, Posture::Production)
            .await
            .unwrap();
        let audit = SessionAudit::with_writer(writer.clone(), vec![7; 48]).unwrap();
        let principal = Principal {
            issuer: "https://issuer.invalid".to_owned(),
            subject: Some("person".to_owned()),
            client: Some("client".to_owned()),
        };
        let trace_a = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
        let trace_b = TraceId::parse("fedcba9876543210fedcba9876543210").unwrap();

        audit
            .begin_session_creation("ref-create", "policy", &principal, false, Some(&trace_a))
            .await
            .unwrap()
            .finish("created")
            .await
            .unwrap();
        let unfinished_traced = audit
            .begin_request_fetch("ref-fetch-unfinished", "policy", Some(&trace_b))
            .await
            .unwrap();
        drop(unfinished_traced);
        let unfinished_untraced = audit
            .begin_response_acceptance("ref-accept-unfinished", "policy", None)
            .await
            .unwrap();
        drop(unfinished_untraced);
        audit
            .begin_wallet_error("ref-error", "policy", "access_denied", Some(&trace_a))
            .await
            .unwrap()
            .finish("access_denied")
            .await
            .unwrap();
        audit
            .record_response_refusal("ref-refusal", "policy", "decryption", Some(&trace_b))
            .await
            .unwrap();
        audit
            .begin_evidence_read(
                "ref-read",
                Some("policy"),
                &principal,
                false,
                Some(&trace_a),
            )
            .await
            .unwrap()
            .finish("delivered_and_consumed")
            .await
            .unwrap();

        writer.wait_for_detached_entries();
        let entries: Vec<Value> = std::fs::read_to_string(journal)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries.len(), 12);

        for (audit_ref, operation, outcome, expected_trace) in [
            (
                "ref-create",
                "session_creation",
                "created",
                Some(trace_a.as_str()),
            ),
            (
                "ref-fetch-unfinished",
                "request_fetch",
                "unfinished",
                Some(trace_b.as_str()),
            ),
            (
                "ref-accept-unfinished",
                "response_acceptance",
                "unfinished",
                None,
            ),
            (
                "ref-error",
                "wallet_error",
                "access_denied",
                Some(trace_a.as_str()),
            ),
            (
                "ref-refusal",
                "response_refusal",
                "decryption",
                Some(trace_b.as_str()),
            ),
            (
                "ref-read",
                "evidence_read",
                "delivered_and_consumed",
                Some(trace_a.as_str()),
            ),
        ] {
            let pair: Vec<&Value> = entries
                .iter()
                .filter(|entry| entry["correlation"] == audit_ref)
                .collect();
            assert_eq!(pair.len(), 2, "{audit_ref}");
            assert_eq!(pair[0]["phase"], "request");
            assert_eq!(pair[1]["phase"], "response");
            assert_eq!(pair[0]["record"]["outcome"], "attempted");
            assert_eq!(pair[1]["record"]["outcome"], outcome);
            for entry in pair {
                let record = entry["record"].as_object().unwrap();
                assert_eq!(
                    record.get("operation").and_then(Value::as_str),
                    Some(operation)
                );
                assert_eq!(
                    record.get("traceId").and_then(Value::as_str),
                    expected_trace
                );
                if expected_trace.is_none() {
                    assert!(!record.contains_key("traceId"));
                }
            }
        }
    }
}
