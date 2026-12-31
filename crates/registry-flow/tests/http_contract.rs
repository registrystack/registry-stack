// SPDX-License-Identifier: Apache-2.0

use axum::http::HeaderMap;
use chrono::Utc;
use registry_flow::{decode, verify_event, Error, HookField, HookSource, HookSubject};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[test]
fn rejects_duplicate_and_lossy_json_before_hashing() {
    for input in [br#"{"x":1,"x":2}"#.as_slice(), br#"{"x":9007199254740993}"#] {
        assert_eq!(decode(input), Err(Error::Malformed));
    }
}

#[tokio::test]
async fn lookup_client_requires_bounded_ordered_summaries() {
    use registry_platform_httputil::{client::BearerToken, PeerPolicy};

    let reference = registry_flow::Reference {
        source: "desk".into(),
        object_type: "service".into(),
        reference: "request-7".into(),
    };
    let item = |n| {
        let run = uuid::Uuid::from_u128(n);
        json!({"run":run, "statusLink":format!("/v1/runs/{run}"),
               "revision":1, "version":"1", "state":"completed",
               "admittedAt":"2026-04-04T01:02:03.123456Z"})
    };
    let mut result = item(1);
    result["output"] = json!({"result":"invoice"});
    let mut details = item(1);
    details["occurrences"] = json!({"byState":{}, "byDisposition":{}, "details":{}});
    let mut wrong_link = item(1);
    wrong_link["statusLink"] = item(2)["statusLink"].clone();
    let mut null_output = item(1);
    null_output["output"] = json!(null);
    let mut null_occurrences = item(1);
    null_occurrences["occurrences"] = json!(null);
    let mut extra = item(1);
    extra["total"] = json!(2);
    let token = BearerToken::new("fixture".to_owned()).unwrap();
    for (reply, accepted) in [
        (json!({"items":[item(1),item(2)]}), true),
        (json!({"items":[item(2),item(1)]}), false),
        (
            json!({"items":(1..=65).map(item).collect::<Vec<_>>()}),
            false,
        ),
        (json!({"items":[result]}), false),
        (json!({"items":[details]}), false),
        (json!({"items":[null_output]}), false),
        (json!({"items":[null_occurrences]}), false),
        (json!({"items":[extra]}), false),
        (json!([[item(1)]]), false),
        (json!({"items":[wrong_link]}), false),
        (json!({"items":[], "nextCursor":"more"}), false),
        (json!({"items":[item(1)], "nextCursor":null}), false),
        (json!({"items":[item(1)], "count":2}), false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client = registry_flow::client::FlowClient::new(
            base.parse().unwrap(),
            PeerPolicy::AcceptDevelopmentPeer,
        )
        .unwrap();
        let app = axum::Router::new().route(
            registry_flow::http::LOOKUP,
            axum::routing::post(move || async move { axum::Json(reply) }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response = client.lookup_page(&token, &reference, None).await;
        server.abort();
        if accepted {
            assert_eq!(response.unwrap().items.len(), 2);
        } else {
            assert!(matches!(response, Err(Error::Unavailable)));
        }
    }
}

#[tokio::test]
async fn start_distinguishes_local_and_remote_key_refusals_from_unavailability() {
    use registry_platform_httputil::{client::BearerToken, PeerPolicy};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = registry_flow::client::FlowClient::new(
        url.parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .unwrap();
    let token = BearerToken::new("fixture".to_owned()).unwrap();
    let app = axum::Router::new().route(
        registry_flow::http::START,
        axum::routing::post(|| async { Error::IdempotencyKeyInvalid }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let remote = client.start(&token, "quote", "valid", &json!({})).await;
    server.abort();
    let _ = server.await;
    let local = client.start(&token, "quote", "bad key", &json!({})).await;
    assert!(matches!(remote, Err(Error::IdempotencyKeyInvalid)));
    assert!(matches!(local, Err(Error::IdempotencyKeyInvalid)));
}

#[tokio::test]
async fn a_refused_person_reaches_the_client_with_its_own_reason() {
    use axum::{body::to_bytes, response::IntoResponse};
    use registry_platform_httputil::{client::BearerToken, PeerPolicy};
    use std::collections::BTreeSet;

    let refusals = || {
        [
            (Error::CallContextInvalid, 400),
            (Error::PersonRequired, 403),
            (Error::PersonNotAllowed, 403),
            (Error::PersonActingFor, 403),
            (Error::PersonExternal, 403),
            (Error::ContextUsed, 409),
        ]
    };
    let mut details = BTreeSet::new();
    for general in [Error::Malformed, Error::Denied, Error::Conflict] {
        let general = general.into_response();
        let general: Value =
            serde_json::from_slice(&to_bytes(general.into_body(), 8192).await.unwrap()).unwrap();
        details.insert(general["detail"].as_str().unwrap().to_owned());
    }
    for (error, status) in refusals() {
        let code = error.to_string();
        let response = error.into_response();
        assert_eq!(response.status().as_u16(), status, "{code}");
        let problem: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(problem["code"], code);
        assert!(
            details.insert(problem["detail"].as_str().unwrap().to_owned()),
            "{code} needs a reason of its own"
        );
    }

    // The flow in the path selects the refusal that the test service answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = registry_flow::client::FlowClient::new(
        url.parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .unwrap();
    let app = axum::Router::new().route(
        registry_flow::http::START,
        axum::routing::post(
            move |axum::extract::Path(flow): axum::extract::Path<String>| async move {
                refusals()
                    .into_iter()
                    .map(|(error, _)| error)
                    .nth(flow.trim_start_matches("flow-").parse().unwrap())
                    .unwrap()
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let token = BearerToken::new("fixture".to_owned()).unwrap();
    for (i, (expected, _)) in refusals().into_iter().enumerate() {
        let answer = client
            .start(&token, &format!("flow-{i}"), "valid", &json!({}))
            .await;
        assert_eq!(answer.err(), Some(expected));
    }
    server.abort();
}

#[test]
fn verifies_original_bytes_before_projecting_and_rejects_retargeting() {
    let now = Utc::now();
    let time = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let id = "00000000-0000-4000-8000-000000000001";
    let envelope = json!({"id":id,"type":"record-created","source":"source-a","time":time,
        "subject":{"recordReference":"opaque","recordRevision":2},"dataschema":"urn:test",
        "data":{"id":"reference","private":"withheld",
            "values":{"address":"hidden","filed-at":time,"empty":null,"list":[],"row":{}},
            "values.filed-at":"unrelated"},"causation":{"root":id,"hop":0}});
    let raw = registry_platform_canonical_json::canonicalize_json(&envelope).unwrap();
    let keys = DeliveryKeys::new(DeliveryKey::new(&[1; 32]).unwrap(), None).unwrap();
    let signature = sign(&keys, id, now.timestamp() as u64, &raw).unwrap();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("webhook-id", id),
        ("webhook-signature", &signature),
        ("webhook-timestamp", &now.timestamp().to_string()),
        ("content-type", "application/json"),
    ] {
        headers.insert(name, value.parse().unwrap());
    }
    let mut source = HookSource {
        subject: HookSubject::Record,
        keys,
        source: "source-a".into(),
        event_type: "record-created".into(),
        schema: "urn:test".into(),
        replay_seconds: 120,
        object_type: "record".into(),
        projection: BTreeMap::from([
            ("recordId".into(), HookField::Data("id".into())),
            ("revision".into(), HookField::Revision),
        ]),
    };
    let event = verify_event(&source, &headers, &raw).unwrap();
    assert_eq!(event.input, json!({"recordId":"reference","revision":2}));
    source
        .projection
        .insert("filedAt".into(), HookField::RecordValue("filed-at".into()));
    let event = verify_event(&source, &headers, &raw).unwrap();
    assert_eq!(
        event.input,
        json!({"recordId":"reference","revision":2,"filedAt":time})
    );
    for field in ["empty", "row", "list", "missing"] {
        source
            .projection
            .insert("filedAt".into(), HookField::RecordValue(field.into()));
        assert!(matches!(
            verify_event(&source, &headers, &raw),
            Err(Error::Invalid)
        ));
    }
    source.projection.remove("filedAt");
    assert!(verify_event(&source, &headers, &[raw.as_slice(), b" "].concat()).is_err());
    source.source = "source-b".into();
    assert!(verify_event(&source, &headers, &raw).is_err());
}

#[test]
fn signed_proposals_require_the_selected_action_and_subject() {
    let now = Utc::now();
    let time = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let id = "00000000-0000-4000-8000-000000000002";
    let envelope = json!({"id":id,"type":"proposal.submitted","source":"source-a","time":time,
        "subject":{"proposalReference":"/v1/proposals/00000000-0000-4000-8000-000000000007","proposalRevision":4},"dataschema":"urn:test",
        "data":{"proposalId":"00000000-0000-4000-8000-000000000007","revision":4,"actionId":"apply-licence","submissionVersion":1},"causation":{"root":id,"hop":0}});
    let raw = registry_platform_canonical_json::canonicalize_json(&envelope).unwrap();
    let keys = DeliveryKeys::new(DeliveryKey::new(&[5; 32]).unwrap(), None).unwrap();
    let signature = sign(&keys, id, now.timestamp() as u64, &raw).unwrap();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("webhook-id", id),
        ("webhook-signature", &signature),
        ("webhook-timestamp", &now.timestamp().to_string()),
        ("content-type", "application/json"),
    ] {
        headers.insert(name, value.parse().unwrap());
    }
    let mut source = HookSource {
        subject: HookSubject::Record,
        keys,
        source: "source-a".into(),
        event_type: "proposal.submitted".into(),
        schema: "urn:test".into(),
        replay_seconds: 120,
        object_type: "proposal".into(),
        projection: BTreeMap::from([
            ("reference".into(), HookField::Reference),
            ("revision".into(), HookField::Revision),
        ]),
    };
    assert!(matches!(
        verify_event(&source, &headers, &raw),
        Err(Error::Denied)
    ));
    source.subject = HookSubject::Proposal {
        action_id: "wrong".into(),
    };
    assert!(matches!(
        verify_event(&source, &headers, &raw),
        Err(Error::Denied)
    ));
    source.subject = HookSubject::Proposal {
        action_id: "apply-licence".into(),
    };
    let event = verify_event(&source, &headers, &raw).unwrap();
    assert_eq!(
        event.input,
        json!({"reference":envelope["subject"]["proposalReference"],"revision":4})
    );
    assert_eq!(event.producer.revision, 4);
    assert_eq!(event.producer.action_id.as_deref(), Some("apply-licence"));
    for (path, wrong) in [
        ("/data/revision", json!(3)),
        (
            "/data/proposalId",
            json!("00000000-0000-4000-8000-000000000009"),
        ),
        ("/data/submissionVersion", json!(0)),
        (
            "/subject",
            json!({"proposalReference":envelope["subject"]["proposalReference"],"revision":4}),
        ),
    ] {
        let mut changed = envelope.clone();
        *changed.pointer_mut(path).unwrap() = wrong;
        let body = registry_platform_canonical_json::canonicalize_json(&changed).unwrap();
        let signed = sign(&source.keys, id, now.timestamp() as u64, &body).unwrap();
        headers.insert("webhook-signature", signed.parse().unwrap());
        assert!(verify_event(&source, &headers, &body).is_err(), "{path}");
    }
}

#[test]
fn document_projection_requires_opaque_contact_and_verified_identity() {
    let input = json!({"application":"fixture:application-32","name":"Test Applicant",
        "recipient":"fixture:person-1","contact":"fixture:mobile-1"});
    let valid: registry_flow::DocumentStart = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(valid).unwrap(), input);
    for field in ["recipient", "contact"] {
        for raw in [
            "+12025550123",
            "2025550123",
            "person@example.test",
            "mailto:person@example.test",
            "tel:+12025550123",
            "(202) 555-0123",
        ] {
            let mut invalid = input.clone();
            invalid[field] = json!(raw);
            assert!(serde_json::from_value::<registry_flow::DocumentStart>(invalid).is_err());
        }
    }
    let mut named = input.clone();
    named["recipientSignInIssuer"] = json!("https://people.example.test");
    let valid: registry_flow::DocumentStart = serde_json::from_value(named.clone()).unwrap();
    assert_eq!(serde_json::to_value(valid).unwrap(), named);
    for wrong in [json!("the city"), json!(""), json!(null)] {
        named["recipientSignInIssuer"] = wrong;
        assert!(serde_json::from_value::<registry_flow::DocumentStart>(named.clone()).is_err());
    }
    let mut spoof = input;
    spoof["caller"] = json!({"issuer":"fake","subject":"fake"});
    assert!(serde_json::from_value::<registry_flow::DocumentStart>(spoof).is_err());
}

#[test]
fn signed_submission_keeps_predecessor_out_of_the_public_input() {
    let now = Utc::now();
    let id = "00000000-0000-4000-8000-000000000003";
    let schema = concat!(
        "urn:breg:event-schema:events:application:application_submitted:sha256:",
        "7fe44e0714de1ae5bab6c3752aac45a67dc92c6fa14222baa7f8940092e62041"
    )
    .to_owned();
    let mut source = HookSource {
        subject: HookSubject::Record,
        keys: DeliveryKeys::new(DeliveryKey::new(&[7; 32]).unwrap(), None).unwrap(),
        source: "source-a".into(),
        event_type: "application_submitted".into(),
        schema,
        replay_seconds: 120,
        object_type: "application".into(),
        projection: BTreeMap::from([
            ("recordId".into(), HookField::Data("recordId".into())),
            ("revision".into(), HookField::Revision),
        ]),
    };
    let record = "00000000-0000-4000-8000-000000000005";
    let mut event = json!({
        "id": id, "source":source.source, "type":source.event_type,
        "time":now.to_rfc3339_opts(chrono::SecondsFormat::Secs,true),
        "subject":{"recordReference":"opaque","recordRevision":4},
        "dataschema":source.schema, "causation":{"root":id,"hop":0},
        "data":{"recordId":record,"revision":4,"recordType":"application",
            "trigger":"patched","packageRevision":"fixture","values":{}}
    });
    let signed = |value: &serde_json::Value, source: &HookSource| {
        let body = registry_platform_canonical_json::canonicalize_json(value).unwrap();
        let signature = sign(&source.keys, id, now.timestamp() as u64, &body).unwrap();
        let mut headers = HeaderMap::new();
        for (k, v) in [
            ("webhook-id", id),
            ("webhook-signature", &signature),
            ("webhook-timestamp", &now.timestamp().to_string()),
            ("content-type", "application/json"),
        ] {
            headers.insert(k, v.parse().unwrap());
        }
        verify_event(source, &headers, &body)
    };
    let absent = signed(&event, &source).unwrap();
    assert!(serde_json::to_value(&absent.producer)
        .unwrap()
        .get("predecessor")
        .is_none());
    for (value, expected) in [
        (json!(null), json!("firstSubmission")),
        (json!(3), json!({"revision":3})),
    ] {
        event["data"]["values"]["replaces-revision"] = value;
        let checked = signed(&event, &source).unwrap();
        assert_eq!(checked.input, json!({"recordId":record,"revision":4}));
        assert_ne!(checked.producer.digest, absent.producer.digest);
        assert_eq!(
            serde_json::to_value(&checked.producer).unwrap()["predecessor"],
            expected
        );
    }
    for invalid in [
        json!(0),
        json!(-1),
        json!(4),
        json!(5),
        json!(1.5),
        json!("3"),
        json!(true),
        json!([]),
        json!({}),
    ] {
        event["data"]["values"]["replaces-revision"] = invalid;
        assert!(signed(&event, &source).is_err());
    }
    event["data"]["values"] = json!({"replaces-revision":2});
    for (key, value) in [
        ("revision", json!(3)),
        ("recordType", json!("other")),
        ("trigger", json!("created")),
        ("values", json!(null)),
    ] {
        let mut changed = event.clone();
        changed["data"][key] = value;
        assert!(signed(&changed, &source).is_err(), "{key}");
    }
    let mut changed = event.clone();
    changed["dataschema"] = json!(source.schema.replace("7fe44e07", "0fe44e07"));
    assert!(signed(&changed, &source).is_err());
    // Neither another installed schema nor another event type opts into the evidence.
    source.schema = changed["dataschema"].as_str().unwrap().into();
    let other = signed(&changed, &source).unwrap();
    assert!(serde_json::to_value(other.producer)
        .unwrap()
        .get("predecessor")
        .is_none());
    source.schema = event["dataschema"].as_str().unwrap().into();
    source.event_type = "record-created".into();
    event["type"] = json!(source.event_type);
    let other = signed(&event, &source).unwrap();
    assert!(serde_json::to_value(other.producer)
        .unwrap()
        .get("predecessor")
        .is_none());

    // V2 opts in by the pinned hook. No event name has intrinsic meaning.
    source.schema = "urn:test:licence".into();
    source.object_type = "licence".into();
    source.event_type = "renewal".into();
    event["type"] = json!(source.event_type);
    event["dataschema"] = json!(source.schema);
    event["data"]["recordType"] = json!("licence");
    event["data"]["values"] = json!({"prior":3,"replaces-revision":1});
    source.subject = HookSubject::BoundRecord {
        predecessor: Some("prior".into()),
    };
    let checked = signed(&event, &source).unwrap();
    assert_eq!(checked.input, json!({"recordId":record,"revision":4}));
    assert_eq!(
        serde_json::to_value(checked.producer).unwrap()["predecessor"],
        json!({"revision":3})
    );
    event["data"]["values"]["prior"] = json!(4);
    assert!(signed(&event, &source).is_err());
    source.subject = HookSubject::BoundRecord { predecessor: None };
    assert!(
        serde_json::to_value(signed(&event, &source).unwrap().producer)
            .unwrap()
            .get("predecessor")
            .is_none()
    );
    event["data"]["recordType"] = json!("other");
    assert!(signed(&event, &source).is_err());
}
