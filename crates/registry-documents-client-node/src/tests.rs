// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_documents_client::{OperatorActionRequest, ProblemCode};

#[test]
fn config_requires_a_closed_object_with_paired_transfer_settings() {
    for config in [
        json!(["https://example.test"]),
        json!({"baseUrl":"https://example.test", "maximumDownloadBytes":null}),
        json!({"baseUrl":"https://example.test", "maximumDownloadBytes":3.5}),
        json!({"baseUrl":"https://example.test", "maximumMutationRetries":1}),
        json!({"baseUrl":"https://example.test", "transferMinimumMilliseconds":1}),
        json!({"baseUrl":"https://example.test", "transferPerMebibyteMilliseconds":1}),
    ] {
        let error = configuration(config).unwrap_err();
        let envelope: Value = serde_json::from_str(&error.reason).unwrap();
        assert_eq!(envelope["kind"], "configuration");
        assert_eq!(envelope["outcomeUnknown"], false);
        assert!(!error.reason.contains("example.test"));
    }
    assert!(configuration(json!({
        "baseUrl":"https://example.test",
        "transferMinimumMilliseconds":60000,
        "transferPerMebibyteMilliseconds":8000,
    }))
    .is_ok());
}

#[test]
fn a_page_has_named_fields_and_distinguishes_omission_from_null() {
    assert_eq!(page(json!({})).unwrap(), PageRequest::default());
    for bad in [
        json!([]),
        json!({"cursor":null}),
        json!({"limit":-1}),
        json!({"limit":1.2}),
        json!({"limt":5}),
        json!({"limit":4294967297_u64}),
    ] {
        let error = page(bad).unwrap_err();
        let envelope: Value = serde_json::from_str(&error.reason).unwrap();
        assert_eq!(envelope["kind"], "invalid-request");
        assert_eq!(envelope["outcomeUnknown"], false);
    }
}

#[test]
fn operator_input_preserves_safe_numbers_above_u32_and_rejects_rounding() {
    let action = |generation| {
        input::<OperatorActionRequest>(json!({
            "expectedGeneration":generation, "reasonCode":"dependency-restored"
        }))
    };
    assert_eq!(
        action(9_007_199_254_740_991.0).unwrap().expected_generation,
        9_007_199_254_740_991
    );
    for bad in [1.5, -1.0, 9_007_199_254_740_992.0] {
        assert!(action(bad).is_err());
    }
}

#[test]
fn a_nested_unsafe_generation_never_reaches_javascript() {
    let result = outcome(Ok(DocumentsComplete {
        value: json!({"items":[{"generation":9_007_199_254_740_992_u64}]}),
        trace_id: "test".into(),
    }));
    let error = result.err().expect("must refuse an unsafe integer");
    let envelope: Value = serde_json::from_str(&error.reason).unwrap();
    assert_eq!(envelope["kind"], "protocol");
    assert_eq!(envelope["outcomeUnknown"], true);
}

#[test]
fn errors_preserve_verified_failure_and_recovery_information() {
    let failure = error_envelope(DocumentsClientError::Protocol {
        status: 200,
        failure: DocumentsProtocolFailure::ContentDigest,
        trace_id: Some("test".into()),
    });
    assert_eq!(failure["protocolFailure"], "content-digest");
    assert_eq!(failure["traceId"], "test");
    assert_eq!(failure["outcomeUnknown"], true);
    let problem = |generation| {
        error_envelope(DocumentsClientError::Problem {
            status: 409,
            code: ProblemCode::OperatorGenerationMismatch,
            current_generation: Some(generation),
            trace_id: None,
        })
    };
    assert_eq!(problem(4)["code"], "operator.generation-mismatch");
    assert_eq!(problem(4)["currentGeneration"], 4);
    assert!(problem(u64::MAX)["currentGeneration"].is_null());
    assert_eq!(problem(u64::MAX)["outcomeUnknown"], false);
}

#[test]
fn accepting_a_development_peer_requires_an_explicit_choice() {
    let settings: Settings = object(json!({"baseUrl":"https://example.test"})).unwrap();
    assert!(settings.refuse_development_peer);
    let settings: Settings = object(json!({
        "baseUrl":"https://example.test", "refuseDevelopmentPeer":false
    }))
    .unwrap();
    assert!(!settings.refuse_development_peer);
}

#[test]
fn local_refusals_preserve_the_clients_value_free_reason() {
    let length = "the content length differs from the reserved length";
    let bound = "the download byte bound must be between 1 byte and 64 MiB";
    for (error, reason) in [
        (
            DocumentsClientError::InvalidRequest { reason: length },
            length,
        ),
        (DocumentsClientError::Configuration { reason: bound }, bound),
    ] {
        let envelope = error_envelope(error);
        assert_eq!(envelope["detail"], reason);
        assert_eq!(envelope["message"], reason);
        assert_eq!(envelope["outcomeUnknown"], false);
    }
}
