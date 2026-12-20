// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

fn refused(case: &Example, snapshot: Snapshot, why: Denied) {
    // Classify a failure at acquisition independently of any mapping.
    assert_eq!(acquire(&case.permit, snapshot).unwrap_err(), why);
}

#[test]
fn membership_is_exact_independent_of_authoritative_reference_order() {
    let mut site = site();
    site.permit.members.reverse();
    let mut source = site.source.clone();
    assert_eq!(site.project(source.clone()).unwrap(), site.expected);
    source.item["contacts"].as_array_mut().unwrap().reverse();
    let mut result = site.expected.clone();
    result["contacts"].as_array_mut().unwrap().reverse();
    assert_eq!(site.project(source.clone()).unwrap(), result);
    source.item["contacts"][1]["id"] = json!("C3");
    refused(&site, source, Denied::Membership);
    let mut short = site.source.clone();
    short.item["contacts"].as_array_mut().unwrap().pop();
    refused(&site, short, Denied::Membership);
    let mut substituted = site.source.clone();
    substituted.item["contacts"][1]["id"] = json!("C1");
    refused(&site, substituted, Denied::Membership);
    let admitted = acquire(&site.permit, site.source.clone()).unwrap();
    assert!(admitted["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c.get("extra").is_none()));
}

#[test]
fn no_incomplete_mixed_or_misaddressed_snapshot_reaches_a_transform() {
    for fixture in [site(), school(), household()] {
        for wrong in [
            "tenant",
            "subject",
            "purpose",
            "kind",
            "revision",
            "continuation",
        ] {
            let mut snapshot = fixture.source.clone();
            match wrong {
                "tenant" => snapshot.scope.tenant = "another",
                "subject" => snapshot.scope.subject = "another",
                "purpose" => snapshot.scope.purpose = "other",
                "kind" => snapshot.scope.kind = "other",
                "revision" => snapshot.pages.last_mut().unwrap().revision = "different",
                _ => snapshot.pages.last_mut().unwrap().next = true,
            }
            refused(
                &fixture,
                snapshot,
                if matches!(wrong, "revision" | "continuation") {
                    Denied::Incomplete
                } else {
                    Denied::Scope
                },
            );
        }
        let mut missing = fixture.source.clone();
        missing.pages.pop();
        refused(&fixture, missing, Denied::Incomplete);
    }
}

#[test]
fn matching_strings_do_not_prove_subject_or_organisation_type() {
    let school = school();
    let mut changed = school.source.clone();
    changed.item["user"]["sourcedId"] = json!("U2");
    changed.item["enrollments"][0]["user"]["sourcedId"] = json!("U2");
    // The two values agree. Only the requester knows which pupil was requested.
    assert_eq!(
        school.plan.apply(&changed.item, Budget::default()).unwrap(),
        school.expected
    );
    refused(&school, changed, Denied::Subject);
    let mut other = school.source.clone();
    other.item["orgs"][0]["type"] = json!("office");
    refused(&school, other, Denied::Reference);
}

#[test]
fn exact_school_links_preserve_enrolment_order() {
    let school = school();
    assert_eq!(
        school.project(school.source.clone()).unwrap(),
        school.expected
    );
    let mut second = school.source.clone();
    second.item["orgs"].as_array_mut().unwrap().insert(
        0,
        json!({
            "sourcedId":"S2","name":"North Test School","type":"school"
        }),
    );
    second.item["enrollments"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "user":{"sourcedId":"U1"},"school":{"sourcedId":"S2"},"role":"student"
        }));
    let mut expected = school.expected.clone();
    expected["schools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"S2","name":"North Test School","role":"P"}));
    assert_eq!(school.project(second.clone()).unwrap(), expected);
    for (field, value, code, target) in [
        (
            "school.sourcedId",
            json!("S9"),
            "mapping.missing",
            "schools[].name",
        ),
        (
            "school.sourcedId",
            json!("S1"),
            "mapping.duplicate",
            "schools",
        ),
        (
            "user.sourcedId",
            json!("U2"),
            "mapping.relationship",
            "schools",
        ),
        (
            "role",
            json!("Student"),
            "mapping.unmapped",
            "schools[].role",
        ),
    ] {
        let mut broken = second.item.clone();
        *broken["enrollments"][1]
            .pointer_mut(&format!("/{}", field.replace('.', "/")))
            .unwrap() = value;
        let error = school.plan.apply(&broken, Budget::default()).unwrap_err();
        assert_eq!((error.code, error.target.as_str()), (code, target));
    }
    for (id, parent) in [
        (json!(1), json!("01")),
        (json!("01"), json!(1)),
        (json!(null), json!(null)),
    ] {
        let mut broken = school.source.item.clone();
        broken["user"]["sourcedId"] = parent;
        broken["enrollments"][0]["user"]["sourcedId"] = id;
        let error = school.plan.apply(&broken, Budget::default()).unwrap_err();
        assert_eq!(
            (error.code, error.target.as_str()),
            ("mapping.relationship", "schools")
        );
    }
}

#[test]
fn only_permitted_clinics_enter_the_household_snapshot() {
    let household = household();
    let mut source = household.source.clone();
    assert_eq!(
        household.project(source.clone()).unwrap(),
        household.expected
    );
    source.item["clinics"].as_array_mut().unwrap().reverse();
    assert_eq!(
        household.project(source.clone()).unwrap(),
        household.expected
    );
    let mut changed = source.clone();
    changed.item["clinics"][1]["region"] = json!("R2");
    refused(&household, changed, Denied::Reference);
    let mut changed = source.item.clone();
    changed["members"][1]["id"] = json!("M2");
    let bad = household
        .plan
        .apply(&changed, Budget::default())
        .unwrap_err();
    assert_eq!(
        (bad.code, bad.target.as_str()),
        ("mapping.duplicate", "members")
    );
    for (id, code) in [("C2", "mapping.duplicate"), ("C3", "mapping.relationship")] {
        let mut changed = source.item.clone();
        changed["clinics"][1]["id"] = json!(id);
        let bad = household
            .plan
            .apply(&changed, Budget::default())
            .unwrap_err();
        assert_eq!((bad.code, bad.target.as_str()), (code, "facility"));
    }
}
