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
use serde_json::{json, Map, Value};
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
    #[error("the audit profile or destination is unavailable")]
    Initialization(#[from] AuditError),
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
        let writer = AuditWriter::open(destination, posture).await?;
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
    ) -> Result<Pending, AuditFailure> {
        let mut record = Map::from_iter([
            ("operation".to_owned(), Value::from("session_creation")),
            ("outcome".to_owned(), Value::from("attempted")),
            ("policy".to_owned(), Value::from(policy_id)),
        ]);
        let scope = if qualify_by_issuer {
            principal.issuer.as_str()
        } else {
            ""
        };
        if let Some(client) = principal.client.as_deref() {
            record.insert(
                "clientPseudonym".to_owned(),
                Value::from(self.pseudonym(CLIENT_CLASS, scope, client)?),
            );
        }
        if let Some(subject) = principal.subject.as_deref() {
            record.insert(
                "subjectPseudonym".to_owned(),
                Value::from(self.pseudonym(SUBJECT_CLASS, scope, subject)?),
            );
        }
        let request = self
            .writer
            .begin(
                OID4VP_AUDIT_SCHEMA,
                audit_ref,
                Value::Object(record),
                json!({"operation":"session_creation","outcome":"unfinished"}),
            )
            .await?;
        Ok(Pending {
            request,
            operation: "session_creation",
        })
    }

    /// Begin serving a request object before it is signed or released.
    pub async fn begin_request_fetch(
        &self,
        audit_ref: &str,
        policy_id: &str,
    ) -> Result<Pending, AuditFailure> {
        let request = self
            .writer
            .begin(
                OID4VP_AUDIT_SCHEMA,
                audit_ref,
                json!({"operation":"request_fetch","outcome":"attempted","policy":policy_id}),
                json!({"operation":"request_fetch","outcome":"unfinished"}),
            )
            .await?;
        Ok(Pending {
            request,
            operation: "request_fetch",
        })
    }

    /// Begin accepting a wallet's presentation. The presentation itself is
    /// never part of the entry.
    pub async fn begin_response_acceptance(
        &self,
        audit_ref: &str,
        policy_id: &str,
    ) -> Result<Pending, AuditFailure> {
        self.begin_plain(
            "response_acceptance",
            audit_ref,
            Some(policy_id),
            None,
            Map::new(),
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
    ) -> Result<Pending, AuditFailure> {
        self.begin_plain(
            "wallet_error",
            audit_ref,
            Some(policy_id),
            Some(category),
            Map::new(),
        )
        .await
    }

    /// Record a refused wallet response of a known session.
    pub async fn record_response_refusal(
        &self,
        audit_ref: &str,
        policy_id: &str,
        category: &'static str,
    ) -> Result<(), AuditFailure> {
        self.begin_plain(
            "response_refusal",
            audit_ref,
            Some(policy_id),
            None,
            Map::new(),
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
        self.begin_plain("evidence_read", audit_ref, policy_id, None, extra)
            .await
    }

    async fn begin_plain(
        &self,
        operation: &'static str,
        audit_ref: &str,
        policy_id: Option<&str>,
        category: Option<&'static str>,
        extra: Map<String, Value>,
    ) -> Result<Pending, AuditFailure> {
        let mut record = extra;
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
        let request = self
            .writer
            .begin(
                OID4VP_AUDIT_SCHEMA,
                audit_ref,
                Value::Object(record),
                json!({"operation": operation, "outcome": "unfinished"}),
            )
            .await?;
        Ok(Pending { request, operation })
    }

    fn pseudonym(&self, class: &str, scope: &str, value: &str) -> Result<String, AuditFailure> {
        self.key_hasher
            .audit_reference_hash(class, scope, value)
            .map_err(|_| AuditFailure::InvalidIdentity)
    }
}

/// An operation whose terminal outcome is still owed. Dropping it records
/// `unfinished`, which covers timeout, cancellation, and early return.
pub struct Pending {
    request: AuditRequest,
    operation: &'static str,
}

impl Pending {
    /// Record the terminal outcome.
    pub async fn finish(mut self, outcome: &'static str) -> Result<(), AuditFailure> {
        self.request
            .respond(json!({"operation": self.operation, "outcome": outcome}))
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
    async fn caller_pseudonyms_keep_the_single_issuer_bytes_and_separate_two_issuers() {
        let directory = tempfile::tempdir().unwrap();
        let journal = directory.path().join("audit.jsonl");
        let destination = AuditDestination::from_settings(
            AuditDestinationKind::File,
            Some(journal.clone()),
            None,
            None,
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
                .begin_session_creation(&format!("session-{index}"), "policy", &principal, qualify)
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
                )
                .await
                .unwrap()
                .finish("released")
                .await
                .unwrap();
        }
        let text = std::fs::read_to_string(journal).unwrap();
        let records: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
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
}
