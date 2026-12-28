// SPDX-License-Identifier: Apache-2.0
use registry_review_protocol::ReviewCorrections;
use serde_json::{json, Value};
use uuid::Uuid;

#[test]
fn formal_return_items_are_closed_named_objects_with_bounded_public_text() {
    let list = |count: usize| {
        json!({"version":1,"corrections":(0..count).map(|id|json!({
            "code":format!("field-{id}"),"instruction":"a".repeat(512),"example":"b".repeat(256)
        })).collect::<Vec<_>>()})
    };
    assert!(ReviewCorrections::read(&list(16)).is_ok());
    assert!(ReviewCorrections::read(&list(17)).is_err());
    for (field, invalid) in [
        ("code", json!("private.field")),
        ("instruction", json!(" ")),
        ("instruction", json!("a".repeat(513))),
        ("example", json!("b".repeat(257))),
        ("example", json!("line\nbreak")),
        ("example", Value::Null),
        ("documentId", json!(Uuid::from_u128(1))),
        ("approvalId", json!("private")),
    ] {
        let mut item = list(1);
        item["corrections"][0][field] = invalid;
        assert!(ReviewCorrections::read(&item).is_err(), "{field}");
    }
}
