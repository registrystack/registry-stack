// SPDX-License-Identifier: Apache-2.0
//! Wire identity only. The submitting service cannot attest membership or
//! authorize a successor through a structurally valid context.
use registry_review_protocol::*;
use serde_json::{json, Value};
use uuid::Uuid;

fn reference(n: u128) -> Value {
    json!({"workId":Uuid::from_u128(100+n),"round":1,"requestId":Uuid::from_u128(200+n),"resultId":Uuid::from_u128(300+n),
        "submissionDigest":ContentDigest::for_bytes(&n.to_le_bytes())})
}

fn bound(n: u128) -> Value {
    json!({"item":{"key":Uuid::from_u128(n),"version":7},"proof":reference(n)})
}

fn decision() -> Value {
    json!({"display":{"label":"Synthetic filing"},"decisionPolicy":{"id":"final_check","version":"2","digest":ContentDigest::for_bytes(b"checked-policy")},
    "work":{"type":"decision","answers":{
        "file":{"entries":[{"proof":reference(3)}]},
        "sites":{"relationship":"sites","entries":[bound(1),bound(2)]}
    }}})
}

fn work(snapshot: Value) -> ReviewWorkSubmission {
    serde_json::from_value(json!({
        "workId":Uuid::from_u128(501),"request":{
            "subject":{"source":"registry","type":"application","id":"a","version":"1","digest":ContentDigest::for_bytes(b"a")},
            "requesterReference":"filing-a","policy":snapshot["decisionPolicy"],
            "work":{"procedure":"checks","step":"decide","round":1},
            "context":{"mode":"submitted","snapshot":snapshot}
        }
    })).unwrap()
}

#[test]
fn the_complete_ordered_set_enters_the_existing_work_commitment() {
    let original = decision();
    let data = ReviewGroupSnapshot::read(&original).unwrap();
    assert_eq!(serde_json::to_value(&data).unwrap(), original);
    let digest =
        |snapshot| work_submission_digest("licensing", "registry", &work(snapshot)).unwrap();
    let validated = digest(original.clone());
    for (path, replacement) in [
        ("/work/answers/sites/entries/1/item/version", json!(8)),
        (
            "/work/answers/sites/entries/1/proof/workId",
            json!(Uuid::from_u128(604)),
        ),
        (
            "/work/answers/file/entries/0/proof/submissionDigest",
            json!(ContentDigest::for_bytes(b"different")),
        ),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = replacement;
        ReviewGroupSnapshot::read(&changed).unwrap();
        assert_ne!(digest(changed), validated);
    }
}

#[test]
fn ambiguous_duplicate_empty_and_reordered_members_cannot_be_submitted() {
    for (path, replacement) in [
        ("/work/answers/file/entries", json!([])),
        ("/work/answers/file/entries", json!([bound(9)])),
        ("/work/answers/sites/entries", json!([bound(2), bound(1)])),
        ("/work/answers/sites/entries", json!([bound(2), bound(2)])),
        ("/work/answers/sites/entries/0/item/version", json!(0)),
        (
            "/work/answers/sites/entries/1/item/key",
            json!(Uuid::from_u128(1)),
        ),
        ("/work/answers/sites/entries/0/proof", reference(3)),
        ("/work/answers/sites/entries/0/proof/round", json!(0)),
        (
            "/work/answers/sites/entries/0/proof/requestId",
            json!(Uuid::from_u128(203)),
        ),
        (
            "/work/answers/sites/entries/0/proof/workId",
            json!(Uuid::nil()),
        ),
        ("/work/answers/sites/relationship", Value::Null),
        ("/work/answers", json!({})),
        ("/display", json!(["private"])),
    ] {
        let mut v = decision();
        *v.pointer_mut(path).unwrap() = replacement;
        assert!(ReviewGroupSnapshot::read(&v).is_err(), "accepted {path}");
    }
}

#[test]
fn a_revisit_identifies_one_item_and_the_exact_preceding_work() {
    let mut snapshot = decision();
    snapshot["work"] = json!({"type":"answer","role":"sites","item":{"key":Uuid::from_u128(1),"version":7},"previous":reference(1)});
    let original = ReviewGroupSnapshot::read(&snapshot).unwrap();
    assert_eq!(serde_json::to_value(&original).unwrap(), snapshot);
    snapshot["work"]["previous"]["resultId"] = json!(Uuid::nil());
    assert!(ReviewGroupSnapshot::read(&snapshot).is_err());
    snapshot["work"]["previous"] = Value::Null;
    assert!(ReviewGroupSnapshot::read(&snapshot).is_err());
}
