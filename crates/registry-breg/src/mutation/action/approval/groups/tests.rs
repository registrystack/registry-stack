// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_review_protocol::{ContentDigest, SubmissionDigest};
use serde_json::json;

fn proof(n: u128) -> Value {
    json!({"workId":Uuid::from_u128(n + 10),"round":1,
        "requestId":Uuid::from_u128(n + 20),"resultId":Uuid::from_u128(n + 30),
        "submissionDigest":SubmissionDigest::for_bytes(&n.to_be_bytes())})
}

fn entry(n: u128) -> Value {
    json!({"item":{"key":Uuid::from_u128(n),"version":7},"proof":proof(n)})
}

fn decision() -> Value {
    json!({
        "display":{"label":"file"},
        "decisionPolicy":{"id":"final_check","version":"2","digest":ContentDigest::for_bytes(b"decision")},
        "work":{"type":"decision","answers":{
            "documents":{"entries":[{"proof":proof(3)}]},
            "visits":{"relationship":"linked","entries":[entry(1),entry(2)]}
        }}
    })
}

fn check(snapshot: Value) -> Result<Vec<Membership>, MutationError> {
    let policy = serde_json::from_value(decision()["decisionPolicy"].clone()).unwrap();
    let groups = serde_json::from_value(json!({
        "visits":{"relationship":"linked","maximumItems":2}
    }))
    .unwrap();
    members(
        &ReviewContext::Submitted { snapshot },
        &json!({"label":"file"}),
        &policy,
        &BTreeSet::from(["documents".into(), "visits".into()]),
        &groups,
    )
}

#[test]
fn the_pinned_decision_has_one_exact_group_and_one_single_answer() {
    let original = decision();
    let approved = check(original.clone()).unwrap();
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0].relationship, "linked");
    let mut single = original.clone();
    single["work"]["answers"]["visits"]["entries"] = json!([entry(1)]);
    assert_eq!(check(single).unwrap()[0].entries.len(), 1);
    for (path, value) in [
        ("/display/label", json!("other")),
        ("/decisionPolicy/version", json!("3")),
        ("/work", json!({"type":"answer","role":"documents"})),
        (
            "/work/answers",
            json!({"visits":original["work"]["answers"]["visits"]}),
        ),
        (
            "/work/answers",
            json!({"documents":original["work"]["answers"]["documents"]}),
        ),
        (
            "/work/answers/documents",
            json!({"relationship":"other","entries":[entry(3)]}),
        ),
        (
            "/work/answers/visits",
            json!({"entries":[{"proof":proof(1)}]}),
        ),
        ("/work/answers/visits/relationship", json!("other")),
        ("/work/answers/visits/entries", json!([])),
        (
            "/work/answers/visits/entries",
            json!([entry(1), entry(2), entry(4)]),
        ),
        ("/work/answers/visits/entries", json!([entry(2), entry(1)])),
        (
            "/work/answers/visits/entries/1/item/key",
            json!(Uuid::from_u128(1)),
        ),
        ("/work/answers/visits/entries/1/proof", proof(3)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(check(changed).is_err(), "{path}");
    }
    let mut extra = original;
    extra["work"]["answers"]["extra"] = json!({"entries":[{"proof":proof(4)}]});
    assert!(check(extra).is_err());
}

#[test]
fn the_current_relationship_must_match_every_approved_key_and_revision() {
    let approved = check(decision()).unwrap();
    let set = &approved[0];
    let row = |id, version| (Some(Uuid::from_u128(id)), Some(version));
    let first = row(1, 7);
    let second = row(2, 7);
    let other = row(3, 7);
    assert!(set.matches(&[first, second]));
    for changed in [
        vec![],
        vec![first],
        vec![second],
        vec![first, second, other],
        vec![first, other],
        vec![first, first],
        vec![second, first],
        vec![first, row(2, 8)],
        vec![first, (None, None)],
        vec![first, (Some(Uuid::from_u128(2)), None)],
    ] {
        assert!(!set.matches(&changed));
    }
}
