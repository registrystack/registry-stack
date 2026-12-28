// SPDX-License-Identifier: Apache-2.0
use super::*;

fn config() -> Config {
    serde_json::from_value(json!({
        "contractDigest":sha256_uri(b"artifacts"),
        "nativeBindingDigest":sha256_uri(b"grant"),
        "guaranteeSeconds":600
    }))
    .unwrap()
}

fn operation() -> Value {
    json!({
        "activity":"call-external", "recipient":"inspections", "purpose":"booking",
        "settings":{"operationName":"inspection.book","version":"1"},
        "inputs":{"applicationRef":{"type":"reference","basis":"confirmed"}},
        "origins":{"applicationRef":{"group":"application","field":"id","provider":"applications","operation":"read"}},
        "outputs":{"status":{"type":"code","codes":["booked","unavailable"],"basis":"confirmed"},
            "bookingId":{"type":"reference","basis":"confirmed","on":["booked"]}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
            "maximumAttempts":3,"retryDelaySeconds":2,"windowSeconds":60,"evidenceSeconds":600}
    })
}

#[test]
fn one_named_operation_requires_close_single_retry_owner_and_confirmed_input() {
    let check = |value| check_contract(&config(), &serde_json::from_value(value).unwrap());
    check(operation()).unwrap();
    for (path, replacement) in [
        ("/activity", json!("read-record")),
        ("/inputs/applicationRef/basis", json!("proposed")),
        ("/inputs/applicationRef/type", json!("string")),
        ("/settings/operationName", json!("inspection.cancel")),
        ("/settings/version", json!("2")),
        (
            "/outputs/status/codes",
            json!(["accepted", "booked", "unavailable"]),
        ),
        ("/outputs/bookingId/on", json!([])),
        ("/recovery/method", json!("read")),
        ("/recovery/protection", json!("none")),
        ("/recovery/settlement", json!("manual")),
        ("/recovery/settlement", Value::Null),
        ("/recovery/evidenceSeconds", json!(601)),
        ("/recovery/windowSeconds", json!(601)),
    ] {
        let mut op = operation();
        *op.pointer_mut(path).unwrap() = replacement;
        assert!(check(op).is_err(), "{path}");
    }
    let mut op = operation();
    op["inputs"]["command"] = json!({"type":"string"});
    assert!(check(op).is_err());
    let mut op = operation();
    op["settings"]["retryOwner"] = json!("facade");
    assert!(check(op).is_err());
    let mut op = operation();
    op["recovery"]["reconciliationIntervalSeconds"] = json!(30);
    assert!(check(op).is_err());
    assert!(serde_json::from_value::<Config>(json!({
        "contractDigest":sha256_uri(b"artifacts"),"nativeBindingDigest":sha256_uri(b"grant"),
        "guaranteeSeconds":600,"retryOwner":"facade"
    }))
    .is_err());
}

#[test]
fn receipts_are_exact_even_when_the_gateway_claims_success() {
    let key = sha256_uri(b"one");
    let digest = sha256_uri(b"request");
    let receipt = json!({"receipt":{"request_key":key,"request_digest":digest,"id":"v1","source_status":201}});
    let read = |mode, status, body| classify(mode, status, body, &key, &digest);
    let Observation::Confirmed {
        output, evidence, ..
    } = read(Mode::Dispatch, 201, receipt.clone())
    else {
        panic!("no commit")
    };
    assert_eq!(output, json!({"status":"booked","bookingId":"v1"}));
    let mut recovered = receipt.clone();
    recovered["receipt"]["source_status"] = json!(200);
    for mode in [Mode::Lookup, Mode::Close] {
        let Observation::Confirmed {
            evidence: proof, ..
        } = read(mode, 200, recovered.clone())
        else {
            panic!("missing receipt")
        };
        assert_eq!(proof, evidence);
    }
    for (field, wrong) in [
        ("request_key", json!(sha256_uri(b"other"))),
        ("request_digest", json!(sha256_uri(b"wrong"))),
        ("id", json!("")),
        ("source_status", json!(202)),
        ("unrelated", json!("value")),
    ] {
        let mut body = receipt.clone();
        body["receipt"][field] = wrong;
        assert!(matches!(
            read(Mode::Dispatch, 201, body),
            Observation::Invalid
        ));
    }
    for status in [200, 202, 204] {
        assert!(!matches!(
            read(Mode::Dispatch, status, receipt.clone()),
            Observation::Confirmed { .. } | Observation::Accepted(_)
        ));
    }
    assert!(matches!(
        read(Mode::Lookup, 404, json!({})),
        Observation::NoReceipt
    ));
    assert!(matches!(
        read(Mode::Dispatch, 409, json!({})),
        Observation::Unknown
    ));
    assert!(!matches!(
        read(Mode::Close, 410, json!({})),
        Observation::Closed { .. }
    ));
    let problem = |code: &str, status: u16| json!({"receipt":{"request_key":key,"request_digest":digest,"code":code,"source_status":status}});
    assert!(matches!(
        read(Mode::Dispatch, 201, problem("duplicate_key", 409)),
        Observation::Unknown
    ));
    assert!(
        matches!(read(Mode::Dispatch,201,problem("slot_taken",409)),Observation::Confirmed {output,..} if output==json!({"status":"unavailable"}))
    );
    for mode in [Mode::Lookup, Mode::Close] {
        assert!(!matches!(
            read(mode, 200, problem("slot_taken", 409)),
            Observation::Confirmed { .. }
        ));
    }
    assert!(
        matches!(read(Mode::Close,200,problem("key_retired",410)),Observation::Closed {evidence} if evidence["key"]==key && evidence["prevented"]==true)
    );
    let mut wrong = problem("key_retired", 410);
    wrong["receipt"]["request_digest"] = json!(sha256_uri(b"wrong"));
    assert!(!matches!(
        read(Mode::Close, 200, wrong),
        Observation::Closed { .. }
    ));
    assert!(!matches!(
        read(Mode::Dispatch, 201, problem("key_retired", 410)),
        Observation::Closed { .. }
    ));
}
