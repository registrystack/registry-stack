// SPDX-License-Identifier: Apache-2.0
//! Selection checks given an owner observation. Native transport, persistence
//! and hosted journeys exercise different boundaries.
use super::*;

fn member(key: u128) -> ReviewMember {
    ReviewMember {
        key: Uuid::from_u128(key),
        version: 1,
    }
}

fn proof() -> ReviewAnswerProof {
    ReviewAnswerProof {
        work_id: Uuid::new_v4(),
        round: 1,
        request_id: Uuid::new_v4(),
        result_id: Uuid::new_v4(),
        submission_digest: ContentDigest::for_bytes(Uuid::new_v4().as_bytes()),
    }
}

fn policy() -> ReviewPolicyClosure {
    let mut project = CaseworkProject::from_slice(include_bytes!(
        "../../../../../products/casework/examples/municipal-review/casework.yaml"
    ))
    .unwrap();
    let pin = project.compile_policy("fire_safety").unwrap().binding();
    let policy = project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "street_event")
        .unwrap();
    policy.answer_roles=serde_json::from_value(json!({
        "plan":{"policy":pin,"procedure":"file","step":"assess","cardinality":"one","outcomes":["found"]},
        "visits":{"policy":pin,"procedure":"visit","step":"assess","cardinality":"each",
                  "relationship":"plots","maximumItems":2,"outcomes":["found"],
                  "result":{"capacity":"capacity"},
                  "revisit":{"outcome":"unable","maximumPasses":3}}
    })).unwrap();
    project.compile_policy("street_event").unwrap()
}

fn observed() -> GroupObservation {
    GroupObservation {
        initiator: HumanIdentity {
            issuer: "https://filing.example.test".to_owned(),
            principal_claim: "sub".to_owned(),
            subject: "person".to_owned(),
        },
        first_submitted_at: "2026-01-08T00:00:00Z".to_owned(),
        relationships: BTreeMap::from([("plots".to_owned(), vec![member(1), member(2)])]),
        facts: json!({}),
        authority: ContentDigest::for_bytes(b"fixture"),
    }
}

#[test]
fn the_decision_requires_exactly_one_final_answer_per_verified_member_and_one_file() {
    let policy = policy();
    let source = observed();
    let snapshot = json!({
        "display":{},"decisionPolicy":policy.binding(),
        "work":{"type":"decision","answers":{
            "plan":{"entries":[{"proof":proof()}]},
            "visits":{"relationship":"plots","entries":[
                {"item":member(1),"proof":proof()},{"item":member(2),"proof":proof()}]}}}
    });
    let valid = |json: &Value| {
        ReviewGroupSnapshot::read(json)
            .is_ok_and(|value| membership(&value, &policy, &source).is_ok())
    };
    assert!(valid(&snapshot));
    for (path, replacement) in [
        ("/work/answers/plan/entries", json!([])),
        (
            "/work/answers/visits/entries",
            json!([{"item":member(2),"proof":proof()}]),
        ),
        ("/work/answers/visits/entries/0/item/version", json!(2)),
        ("/work/answers/visits/entries/1/item", json!(member(3))),
        ("/work/answers/visits/entries/1/item", json!(member(1))),
        ("/work/answers/visits/relationship", json!("parcels")),
        (
            "/work/answers/visits/entries/1/proof",
            snapshot["work"]["answers"]["plan"]["entries"][0]["proof"].clone(),
        ),
    ] {
        let mut wrong = snapshot.clone();
        *wrong.pointer_mut(path).unwrap() = replacement;
        assert!(!valid(&wrong), "{path}");
    }
    let mut missing = snapshot.clone();
    missing["work"]["answers"]
        .as_object_mut()
        .unwrap()
        .remove("plan");
    assert!(!valid(&missing));
    let mut extra = snapshot.clone();
    extra["work"]["answers"]["duplicate"] = json!({"entries":[{"proof":proof()}]});
    assert!(!valid(&extra));
}

#[test]
fn role_and_item_must_match_the_owner_read_before_any_answer_admission() {
    let policy = policy();
    let source = observed();
    for (name, item, allowed) in [
        ("plan", None, true),
        ("plan", Some(member(1)), false),
        ("visits", None, false),
        ("visits", Some(member(2)), true),
        ("visits", Some(member(3)), false),
        ("unknown", None, false),
    ] {
        let snapshot = ReviewGroupSnapshot {
            decision_policy: policy.binding(),
            display: json!({}),
            work: ReviewGroupWork::Answer {
                role: name.into(),
                item,
                previous: None,
            },
        };
        assert_eq!(membership(&snapshot, &policy, &source).is_ok(), allowed);
    }
}

#[test]
fn the_latest_answer_allows_a_bounded_revisit_or_a_final_projection_never_both() {
    let policy = policy();
    let role = &policy.answer_roles["visits"];
    let item = Some(member(1));
    let answer = |outcome: &str, pass| Answer {
        outcome: outcome.to_owned(),
        display: json!({"venue":"Hall"}),
        result: Some(json!({"capacity":23,"conditions":"not selected"})),
        until: Utc::now(),
        pass,
    };
    for pass in 1..=3 {
        let revisit = answer("unable", pass);
        assert!(revisit.project(role, item, &json!({})).is_err());
        assert_eq!(revisit.next_pass(role).ok(), (pass < 3).then_some(pass + 1));
        let final_answer = answer("found", pass);
        assert!(final_answer.next_pass(role).is_err());
        let shown = final_answer.project(role, item, &json!({})).unwrap();
        assert_eq!(
            json!(shown),
            json!({"item":item,"outcome":"found","result":{"capacity":23}})
        );
        assert!(role.validates_findings(&[shown]));
    }
    let unavailable = answer("other", 1);
    assert!(unavailable.next_pass(role).is_err());
    assert!(unavailable.project(role, item, &json!({})).is_err());
    let mut mapped = role.clone();
    mapped.question = serde_json::from_value(json!({"venue":"location"})).unwrap();
    let final_answer = answer("found", 1);
    assert!(final_answer
        .project(&mapped, item, &json!({"location":"Hall"}))
        .is_ok());
    assert!(final_answer
        .project(&mapped, item, &json!({"location":"Park"}))
        .is_err());
}
