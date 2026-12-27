use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use registry_evidence_oid4vci::{
    audit::{CredentialDeliveryOutcome, DeliveryAudit, DeliveryAuditError},
    authorizer::AuthorizedOffer,
};
use registry_platform_audit::AuditWriter;
use registry_platform_httpsec::TraceId;
use serde_json::Value;

const CLIENT_CANARY: &str = "private-offer-client-canary";
const SUBJECT_CANARY: &str = "private-offer-subject-canary";
const EXCHANGE_ID: &str = "exchange-correlation-123";

#[derive(Clone, Default)]
struct CapturedLines(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("capture lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl CapturedLines {
    fn entries(&self) -> Vec<Value> {
        let bytes = self.0.lock().expect("capture lock").clone();
        String::from_utf8(bytes)
            .expect("audit is UTF-8 JSON Lines")
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit entry is JSON"))
            .collect()
    }
}

#[tokio::test]
async fn a_second_writer_is_told_what_to_stop_and_not_the_configured_path() {
    let directory = tempfile::tempdir().unwrap();
    let destination = registry_platform_audit::AuditDestination::from_settings(
        registry_platform_audit::AuditDestinationKind::File,
        Some(directory.path().join("canary.jsonl")),
        None,
        Some(90),
    )
    .unwrap();
    let open = || {
        DeliveryAudit::initialize(
            destination.clone(),
            zeroize::Zeroizing::new(vec![7; 48]),
            registry_platform_config::Posture::Production,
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
async fn offer_audit_refuses_an_exchange_without_a_verified_identity() {
    let captured = CapturedLines::default();
    let audit = DeliveryAudit::with_writer(
        AuditWriter::from_line_sink(
            Box::new(captured.clone()),
            registry_platform_config::Posture::Production,
        ),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("the audit profile is valid");

    assert!(matches!(
        audit
            .begin_offer_creation("unattributed-exchange", &AuthorizedOffer::default(), None)
            .await,
        Err(DeliveryAuditError::InvalidIdentity)
    ));
    assert!(captured.entries().is_empty());
}

#[tokio::test]
async fn offer_and_delivery_audit_is_correlated_and_privacy_safe() {
    let captured = CapturedLines::default();
    let audit = DeliveryAudit::with_writer(
        AuditWriter::from_line_sink(
            Box::new(captured.clone()),
            registry_platform_config::Posture::Production,
        ),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("the audit profile is valid");

    audit
        .begin_offer_creation(
            EXCHANGE_ID,
            &AuthorizedOffer {
                client: Some(CLIENT_CANARY.to_owned()),
                subject: Some(SUBJECT_CANARY.to_owned()),
            },
            None,
        )
        .await
        .expect("offer audit request is accepted")
        .created()
        .await
        .expect("offer audit response is accepted");
    audit
        .begin_credential_delivery(EXCHANGE_ID, None)
        .await
        .expect("delivery audit request is accepted")
        .finish(CredentialDeliveryOutcome::Released)
        .await
        .expect("delivery audit response is accepted");

    let entries = captured.entries();
    assert_eq!(entries.len(), 4);
    assert!(entries
        .iter()
        .all(|entry| entry["correlation"] == EXCHANGE_ID));
    assert!(entries
        .iter()
        .all(|entry| !entry["record"].as_object().unwrap().contains_key("traceId")));
    assert_eq!(entries[0]["record"]["operation"], "offer_creation");
    assert_eq!(entries[1]["record"]["outcome"], "created");
    assert_eq!(entries[2]["record"]["operation"], "credential_delivery");
    assert_eq!(entries[3]["record"]["outcome"], "released");

    let rendered = serde_json::to_string(&entries).expect("audit entries render");
    assert!(!rendered.contains(CLIENT_CANARY));
    assert!(!rendered.contains(SUBJECT_CANARY));
    assert!(entries[0]["record"]["clientPseudonym"]
        .as_str()
        .is_some_and(|value| value.starts_with("hmac-sha256:")));
    assert!(entries[0]["record"]["subjectPseudonym"]
        .as_str()
        .is_some_and(|value| value.starts_with("hmac-sha256:")));
}

#[tokio::test]
async fn offer_and_delivery_audit_records_optional_trace_id_on_both_halves_including_refused_and_unfinished(
) {
    let captured = CapturedLines::default();
    let writer = AuditWriter::from_line_sink(
        Box::new(captured.clone()),
        registry_platform_config::Posture::Production,
    );
    let audit =
        DeliveryAudit::with_writer(writer.clone(), b"0123456789abcdef0123456789abcdef".to_vec())
            .expect("the audit profile is valid");
    let actor = AuthorizedOffer {
        client: Some(CLIENT_CANARY.to_owned()),
        subject: Some(SUBJECT_CANARY.to_owned()),
    };

    let offer_created_trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let offer_refused_trace = TraceId::parse("1123456789abcdef0123456789abcdef").unwrap();
    let offer_unfinished_trace = TraceId::parse("2123456789abcdef0123456789abcdef").unwrap();
    let delivery_released_trace = TraceId::parse("3123456789abcdef0123456789abcdef").unwrap();
    let delivery_refused_trace = TraceId::parse("4123456789abcdef0123456789abcdef").unwrap();
    let delivery_unfinished_trace = TraceId::parse("5123456789abcdef0123456789abcdef").unwrap();

    audit
        .begin_offer_creation("offer-created", &actor, Some(&offer_created_trace))
        .await
        .unwrap()
        .created()
        .await
        .unwrap();
    audit
        .begin_offer_creation("offer-refused", &actor, Some(&offer_refused_trace))
        .await
        .unwrap()
        .refused()
        .await
        .unwrap();
    drop(
        audit
            .begin_offer_creation("offer-unfinished", &actor, Some(&offer_unfinished_trace))
            .await
            .unwrap(),
    );

    let delivery_outcomes = [
        (
            "delivery-released",
            CredentialDeliveryOutcome::Released,
            "released",
            &delivery_released_trace,
        ),
        (
            "delivery-proof-refused",
            CredentialDeliveryOutcome::ProofRefused,
            "proof_refused",
            &delivery_refused_trace,
        ),
        (
            "delivery-evidence-refused",
            CredentialDeliveryOutcome::EvidenceRefused,
            "evidence_refused",
            &delivery_refused_trace,
        ),
        (
            "delivery-evidence-unavailable",
            CredentialDeliveryOutcome::EvidenceUnavailable,
            "evidence_unavailable",
            &delivery_refused_trace,
        ),
        (
            "delivery-internal-error",
            CredentialDeliveryOutcome::InternalError,
            "internal_error",
            &delivery_refused_trace,
        ),
    ];
    for (correlation, outcome, _, trace) in delivery_outcomes {
        audit
            .begin_credential_delivery(correlation, Some(trace))
            .await
            .unwrap()
            .finish(outcome)
            .await
            .unwrap();
    }
    drop(
        audit
            .begin_credential_delivery("delivery-unfinished", Some(&delivery_unfinished_trace))
            .await
            .unwrap(),
    );
    drop(
        audit
            .begin_credential_delivery("delivery-untraced-unfinished", None)
            .await
            .unwrap(),
    );

    writer.wait_for_detached_entries();
    let entries = captured.entries();
    assert_eq!(entries.len(), 20);

    let mut expected = vec![
        (
            "offer-created",
            "offer_creation",
            "created",
            Some(offer_created_trace.as_str()),
        ),
        (
            "offer-refused",
            "offer_creation",
            "refused",
            Some(offer_refused_trace.as_str()),
        ),
        (
            "offer-unfinished",
            "offer_creation",
            "unfinished",
            Some(offer_unfinished_trace.as_str()),
        ),
        (
            "delivery-unfinished",
            "credential_delivery",
            "unfinished",
            Some(delivery_unfinished_trace.as_str()),
        ),
        (
            "delivery-untraced-unfinished",
            "credential_delivery",
            "unfinished",
            None,
        ),
    ];
    for (correlation, _, outcome_name, trace) in delivery_outcomes {
        expected.push((
            correlation,
            "credential_delivery",
            outcome_name,
            Some(trace.as_str()),
        ));
    }

    for (correlation, operation, terminal_outcome, expected_trace) in expected {
        let pair: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry["correlation"] == correlation)
            .collect();
        assert_eq!(
            pair.len(),
            2,
            "{correlation}: expected request/response pair"
        );
        assert_eq!(pair[0]["phase"], "request", "{correlation}");
        assert_eq!(pair[1]["phase"], "response", "{correlation}");
        assert_eq!(pair[0]["record"]["operation"], operation, "{correlation}");
        assert_eq!(pair[0]["record"]["outcome"], "attempted", "{correlation}");
        assert_eq!(pair[1]["record"]["operation"], operation, "{correlation}");
        assert_eq!(
            pair[1]["record"]["outcome"], terminal_outcome,
            "{correlation}"
        );
        for entry in pair {
            let record = entry["record"].as_object().unwrap();
            assert_eq!(
                record.get("traceId").and_then(Value::as_str),
                expected_trace,
                "{correlation}: unexpected traceId"
            );
            if expected_trace.is_none() {
                assert!(
                    !record.contains_key("traceId"),
                    "{correlation}: traceId must be omitted"
                );
            }
            assert!(
                record.keys().all(|key| matches!(
                    key.as_str(),
                    "operation" | "outcome" | "clientPseudonym" | "subjectPseudonym" | "traceId"
                )),
                "{correlation}: unexpected audit record field"
            );
        }
    }

    let rendered = serde_json::to_string(&entries).expect("audit entries render");
    assert!(
        !rendered.contains(CLIENT_CANARY),
        "audit exposed client canary"
    );
    assert!(
        !rendered.contains(SUBJECT_CANARY),
        "audit exposed subject canary"
    );
}
