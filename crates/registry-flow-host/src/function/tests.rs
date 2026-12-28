// SPDX-License-Identifier: Apache-2.0
use super::*;

fn pin() -> Config {
    serde_json::from_value(json!({"service":"fees", "handler":"estimate",
        "bundleDigest": format!("sha256:{}", "a".repeat(64))}))
    .unwrap()
}

fn operation() -> Operation {
    serde_json::from_value(json!({
        "activity":"call-external", "recipient":"fees", "purpose":"estimate", "function":pin(),
        "settings":{"version":"1"}, "origins":{},
        "inputs":{"cents":{"type":"integer","minimum":0,"maximum":10000,"basis":"confirmed"}},
        "outputs":{"status":{"type":"code","codes":["ready"],"basis":"derived"},
            "charge":{"type":"integer","minimum":0,"maximum":10000,"basis":"derived"}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":30,"evidenceSeconds":3600}
    }))
    .unwrap()
}

#[test]
fn operator_and_export_must_name_the_same_full_revision_and_handler() {
    let op = operation();
    assert!(accepts(&pin(), &op));
    for (field, value) in [
        ("handler", "other".to_string()),
        ("service", "other".to_string()),
        ("bundleDigest", format!("sha256:{}b", "a".repeat(63))),
    ] {
        let mut changed = json!(pin());
        changed[field] = value.into();
        let other = serde_json::from_value(changed).unwrap();
        assert!(!accepts(&other, &op));
    }
    let mut op = op;
    op.function = None;
    assert!(!accepts(&pin(), &op));
}

#[test]
fn no_endpoint_tail_or_credentials_off_the_approved_transport() {
    let url = |origin: &str| gateway(origin.parse().unwrap(), &pin());
    assert_eq!(
        url("http://127.0.0.1:8120").unwrap().as_str(),
        "http://127.0.0.1:8120/api/machine/functions/estimate"
    );
    for invalid in [
        "http://127.0.0.1:8120/latest",
        "http://127.0.0.1:8120/?x=y",
        "http://127.0.0.1:8120/#preview",
        "http://fees.example.test",
    ] {
        assert!(url(invalid).is_err());
    }
}

#[test]
fn closed_fields_do_not_disclose_authority_or_accept_a_surplus_reply() {
    let op = operation();
    assert!(closed(&op.inputs, &json!({"cents":0})));
    for bad in [
        json!({"cents":-1}),
        json!({"cents":10001}),
        json!({"cents":null}),
        json!({"cents":1,"actor":"extra"}),
        json!({"cents":"99"}),
    ] {
        assert!(!closed(&op.inputs, &bad));
    }
    assert!(answer(&op.outputs, br#"{"status":"ready","charge":10000}"#).is_ok());
    for bad in [
        r#"{"status":"ready","charge":10001}"#,
        r#"{"status":"ready","charge":1,"charge":2}"#,
        r#"{"status":"ready","charge":1,"subject":"extra"}"#,
        r#"{"status":"other","charge":1}"#,
        r#"{"status":"ready"}"#,
    ] {
        assert!(answer(&op.outputs, bad.as_bytes()).is_err());
    }
}
