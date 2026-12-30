// SPDX-License-Identifier: Apache-2.0

//! The minimized audit stream for browser review operations. It names people
//! and the page's client only by keyed pseudonyms, and never holds a token, a
//! cookie, a CSRF value, a record value, or a network address.

use axum::http::HeaderMap;
use registry_platform_audit::{AuditKeyHasher, AuditRequest, AuditUnavailable, AuditWriter};
use registry_platform_httpsec::{TraceContext, TraceId};
use serde_json::{json, Value};
use uuid::Uuid;

const AUDIT_SCHEMA: &str = "registry-confirmation-audit/v1";
const PRINCIPAL_CLASS: &str = "confirmation-principal-v1";
const CLIENT_CLASS: &str = "confirmation-client-v1";

/// Extract one validated inbound W3C Trace Context v0 `traceId` without
/// generating a fallback trace. The identifier is request-local correlation
/// only and never grants authority.
pub(crate) fn inbound_trace_id(headers: &HeaderMap) -> Option<TraceId> {
    TraceContext::from_inbound(headers).map(|trace| trace.trace_id)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    SignIn,
    Read,
    Submit,
    SignOut,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::Read => "read",
            Self::Submit => "submit",
            Self::SignOut => "sign-out",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Outcome {
    Ok,
    Refused,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
        }
    }
}

pub(crate) struct Journal {
    writer: AuditWriter,
    hasher: AuditKeyHasher,
    client: String,
}

/// One accepted request entry whose terminal response is still owed.
#[must_use = "dropping an audit operation records an unfinished outcome"]
pub(crate) struct Operation {
    request: AuditRequest,
    action: Action,
    client: String,
    citizen: Option<String>,
    proposal_id: Option<String>,
    trace_id: Option<TraceId>,
}

/// A pseudonym could not be derived.
#[derive(Debug)]
pub(crate) struct PseudonymError;

impl Journal {
    pub(crate) fn new(
        writer: AuditWriter,
        hasher: AuditKeyHasher,
        issuer: &str,
        client_id: &str,
    ) -> Result<Self, PseudonymError> {
        let client = pseudonym(&hasher, CLIENT_CLASS, &json!([issuer, client_id]))?;
        Ok(Self {
            writer,
            hasher,
            client,
        })
    }

    /// The stable pseudonym of one signed-in person at one provider.
    pub(crate) fn citizen(&self, issuer: &str, subject: &str) -> Result<String, PseudonymError> {
        pseudonym(&self.hasher, PRINCIPAL_CLASS, &json!([issuer, subject]))
    }

    /// Record an operation before provider or registry I/O starts.
    pub(crate) async fn begin(
        &self,
        action: Action,
        citizen: Option<&str>,
        proposal_id: Option<&str>,
        trace_id: Option<TraceId>,
    ) -> Result<Operation, AuditUnavailable> {
        let citizen = citizen.map(str::to_owned);
        let proposal_id = proposal_id.map(str::to_owned);
        let request_record = record(
            action,
            None,
            &self.client,
            citizen.as_deref(),
            proposal_id.as_deref(),
            trace_id.as_ref(),
        );
        let unfinished = record(
            action,
            Some("unfinished"),
            &self.client,
            citizen.as_deref(),
            proposal_id.as_deref(),
            trace_id.as_ref(),
        );
        let request = self
            .writer
            .begin(
                AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                request_record,
                unfinished,
            )
            .await?;
        Ok(Operation {
            request,
            action,
            client: self.client.clone(),
            citizen,
            proposal_id,
            trace_id,
        })
    }

    pub(crate) async fn ready(&self) -> bool {
        self.writer.ready().await
    }
}

impl Operation {
    /// Append the terminal response before the protected result is released.
    /// `citizen` supplies the principal learned during sign-in.
    pub(crate) async fn finish(
        self,
        outcome: Outcome,
        citizen: Option<&str>,
    ) -> Result<(), AuditUnavailable> {
        let citizen = citizen.or(self.citizen.as_deref());
        let response = record(
            self.action,
            Some(outcome.as_str()),
            &self.client,
            citizen,
            self.proposal_id.as_deref(),
            self.trace_id.as_ref(),
        );
        self.request.finish(response).await
    }
}

fn record(
    action: Action,
    outcome: Option<&str>,
    client: &str,
    citizen: Option<&str>,
    proposal_id: Option<&str>,
    trace_id: Option<&TraceId>,
) -> Value {
    let mut record = json!({
        "event": "confirmation",
        "action": action.as_str(),
        "clientPseudonym": client,
    });
    if let Some(outcome) = outcome {
        record["outcome"] = Value::from(outcome);
    }
    if let Some(citizen) = citizen {
        record["principalPseudonym"] = Value::from(citizen);
    }
    if let Some(proposal_id) = proposal_id {
        record["proposalId"] = Value::from(proposal_id);
    }
    if let Some(trace_id) = trace_id {
        record["traceId"] = Value::from(trace_id.as_str());
    }
    record
}

fn pseudonym(
    hasher: &AuditKeyHasher,
    class: &str,
    input: &Value,
) -> Result<String, PseudonymError> {
    hasher
        .audit_reference_hash(class, "", &input.to_string())
        .map_err(|_| PseudonymError)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use registry_platform_audit::{AuditProfile, AuditWriter};

    use super::*;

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
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn journal(lines: &Lines) -> (Journal, AuditWriter) {
        let writer = AuditWriter::from_line_sink(
            Box::new(lines.clone()),
            registry_platform_config::Posture::Production,
        );
        let journal = Journal::new(
            writer.clone(),
            AuditProfile::unkeyed_dev_only().key_hasher(),
            "https://issuer.example",
            "review-page",
        )
        .unwrap();
        (journal, writer)
    }

    #[tokio::test]
    async fn a_cancelled_operation_gets_a_minimized_unfinished_response() {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let operation = journal
            .begin(
                Action::Submit,
                Some("principal-pseudonym"),
                Some("request-1"),
                None,
            )
            .await
            .unwrap();

        drop(operation);
        writer.wait_for_detached_entries();

        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"]["outcome"], "unfinished");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        for entry in &entries {
            let record = entry["record"].as_object().unwrap();
            assert!(record.keys().all(|key| matches!(
                key.as_str(),
                "event"
                    | "action"
                    | "outcome"
                    | "clientPseudonym"
                    | "principalPseudonym"
                    | "proposalId"
            )));
        }
    }

    #[tokio::test]
    async fn concurrent_access_to_one_draft_keeps_success_and_cancellation_correlations_independent(
    ) {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let (first, second) = tokio::join!(
            journal.begin(Action::Read, Some("principal"), Some("request-1"), None),
            journal.begin(Action::Read, Some("principal"), Some("request-1"), None),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        let first_correlation = first.request.correlation().to_owned();
        let second_correlation = second.request.correlation().to_owned();
        assert_ne!(first_correlation, second_correlation);

        first.finish(Outcome::Ok, None).await.unwrap();
        drop(second);
        writer.wait_for_detached_entries();

        let entries = lines.entries();
        for (correlation, outcome) in [
            (first_correlation, "ok"),
            (second_correlation, "unfinished"),
        ] {
            let paired: Vec<_> = entries
                .iter()
                .filter(|entry| entry["correlation"] == correlation)
                .collect();
            assert_eq!(paired.len(), 2, "{entries:?}");
            assert!(paired.iter().any(|entry| entry["phase"] == "request"));
            assert!(paired.iter().any(|entry| {
                entry["phase"] == "response" && entry["record"]["outcome"] == outcome
            }));
        }
    }

    #[tokio::test]
    async fn inbound_trace_id_stays_request_local_across_completed_and_unfinished_pairs() {
        const FIRST_TRACE: &str = "0123456789abcdef0123456789abcdef";
        const SECOND_TRACE: &str = "fedcba9876543210fedcba9876543210";
        const SPAN: &str = "1122334455667788";

        let mut valid = HeaderMap::new();
        valid.insert(
            "traceparent",
            format!("00-{FIRST_TRACE}-{SPAN}-01").parse().unwrap(),
        );
        valid.insert("tracestate", "vendor=opaque".parse().unwrap());
        let mut malformed = HeaderMap::new();
        malformed.insert("traceparent", "malformed".parse().unwrap());

        assert_eq!(
            inbound_trace_id(&valid).as_ref().map(TraceId::as_str),
            Some(FIRST_TRACE)
        );
        assert_eq!(inbound_trace_id(&malformed), None);
        assert_eq!(inbound_trace_id(&HeaderMap::new()), None);

        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let first = journal
            .begin(
                Action::Read,
                Some("principal"),
                Some("request-1"),
                inbound_trace_id(&valid),
            )
            .await
            .unwrap();
        let first_correlation = first.request.correlation().to_owned();
        first.finish(Outcome::Ok, None).await.unwrap();

        let second = journal
            .begin(
                Action::Submit,
                Some("principal"),
                Some("request-1"),
                Some(TraceId::parse(SECOND_TRACE).unwrap()),
            )
            .await
            .unwrap();
        let second_correlation = second.request.correlation().to_owned();
        drop(second);

        let third = journal
            .begin(Action::SignOut, Some("principal"), None, None)
            .await
            .unwrap();
        let third_correlation = third.request.correlation().to_owned();
        third.finish(Outcome::Refused, None).await.unwrap();

        writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 6, "{entries:?}");
        for (correlation, expected_outcome, expected_trace) in [
            (first_correlation, "ok", Some(FIRST_TRACE)),
            (second_correlation, "unfinished", Some(SECOND_TRACE)),
            (third_correlation, "refused", None),
        ] {
            let paired: Vec<_> = entries
                .iter()
                .filter(|entry| entry["correlation"] == correlation)
                .collect();
            assert_eq!(paired.len(), 2, "{entries:?}");
            for entry in &paired {
                let record = entry["record"].as_object().unwrap();
                assert_eq!(
                    record.get("traceId").and_then(Value::as_str),
                    expected_trace,
                    "{entry:?}"
                );
                if expected_trace.is_none() {
                    assert!(!record.contains_key("traceId"), "{entry:?}");
                }
                assert!(record.keys().all(|key| matches!(
                    key.as_str(),
                    "event"
                        | "action"
                        | "outcome"
                        | "clientPseudonym"
                        | "principalPseudonym"
                        | "proposalId"
                        | "traceId"
                )));
            }
            assert!(paired.iter().any(|entry| {
                entry["phase"] == "response" && entry["record"]["outcome"] == expected_outcome
            }));
        }
    }
}
