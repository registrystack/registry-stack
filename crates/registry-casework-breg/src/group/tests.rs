// SPDX-License-Identifier: Apache-2.0
use super::*;

fn source() -> Value {
    json!({
        "baseUrl":"https://registry.example.test", "tokenRef":"secret:file/review-reader",
        "source":"notice-source","registryRevision":ContentDigest::for_bytes(b"registration"),
        "profile":"membership","recordType":"notice",
        "procedure":"notice","step":"approve","subjectFields":["title"],
        "issuerField":"filedByIssuer","subjectField":"filedBy","claimField":"claim",
        "firstSubmittedAt":"filedAt"
    })
}

#[test]
fn the_operator_pins_filing_fields_and_a_bounded_member_set() {
    let source: BregGroupBinding = serde_json::from_value(source()).unwrap();
    source.check().unwrap();
    assert_eq!(source.selection().len(), 5);
    for fields in [
        json!([]),
        json!(["recordId"]),
        json!(["revision"]),
        json!(["filedAt"]),
        json!(["title", "title"]),
    ] {
        let mut bad = source.clone();
        let Ok(names) = serde_json::from_value(fields) else {
            continue;
        };
        bad.subject_fields = names;
        assert!(bad.check().is_err());
    }
    let one = ("11111111-1111-4111-8111-111111111111", "1");
    let two = ("a2222222-2222-4222-8222-222222222222", "2");
    let expected = vec![
        ReviewMember {
            key: one.0.parse().unwrap(),
            version: 1,
        },
        ReviewMember {
            key: two.0.parse().unwrap(),
            version: 2,
        },
    ];
    assert_eq!(members([one, two], false, 2).unwrap(), expected);
    assert!(members([one, two], true, 2).is_err());
    assert!(members([one, two], false, 1).is_err());
    for rows in [
        vec![two, one],
        vec![one, one],
        vec![(one.0, "0")],
        vec![(one.0, "01")],
        vec![(one.0, "9007199254740992")],
        vec![("00000000-0000-0000-0000-000000000000", "1")],
        vec![("A2222222-2222-4222-8222-222222222222", "1")],
    ] {
        assert!(members(rows, false, 2).is_err());
    }
}

#[test]
fn a_complete_empty_membership_is_an_observation_but_a_partial_page_is_not() {
    assert!(members([], false, 8).is_ok_and(|set| set.is_empty()));
    assert!(members([], true, 8).is_err());
}
