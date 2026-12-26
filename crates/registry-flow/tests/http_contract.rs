// SPDX-License-Identifier: Apache-2.0

use axum::http::HeaderMap;
use chrono::Utc;
use registry_flow::{decode, verify_event, Error, HookField, HookSource};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn rejects_duplicate_and_lossy_json_before_hashing() {
    for input in [br#"{"x":1,"x":2}"#.as_slice(), br#"{"x":9007199254740993}"#] {
        assert_eq!(decode(input), Err(Error::Malformed));
    }
}

#[test]
fn verifies_original_bytes_before_projecting_and_rejects_retargeting() {
    let now = Utc::now();
    let time = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let id = "00000000-0000-4000-8000-000000000001";
    let envelope = json!({"id":id,"type":"record-created","source":"source-a","time":time,
        "subject":{"recordReference":"opaque","recordRevision":2},"dataschema":"urn:test",
        "data":{"id":"reference","private":"withheld"},"causation":{"root":id,"hop":0}});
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
    assert!(verify_event(&source, &headers, &[raw.as_slice(), b" "].concat()).is_err());
    source.source = "source-b".into();
    assert!(verify_event(&source, &headers, &raw).is_err());
}
