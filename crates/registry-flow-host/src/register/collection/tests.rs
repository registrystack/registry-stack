// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn nested_children_need_a_complete_owner_schema_and_stable_sibling_keys() {
    let exits: Field = serde_json::from_value(json!({
        "type":"collection","identity":"exit","maximumItems":2,"maximumBytes":256,"basis":"confirmed",
        "items":{
            "exit":{"type":"reference","basis":"confirmed"},
            "label":{"type":"string","basis":"confirmed","maximumLength":24}
        }
    })).unwrap();
    let schema = json!({"type":"array","maxItems":2,"x-registry-maxBytes":256,
        "items":{"type":"object","required":["exit","label"],"additionalProperties":false,
            "properties":{"exit":{"type":"string","minLength":1,"maxLength":8},
                "label":{"type":"string","minLength":1,"maxLength":24}}}});
    assert!(matches_child(&exits, &schema));
    for (path, value) in [
        ("/maxItems", json!(3)),
        ("/x-registry-maxBytes", json!(257)),
        ("/items/required", json!(["label"])),
        ("/items/additionalProperties", json!(true)),
        ("/items/properties/exit/type", json!("integer")),
        ("/items/properties/label/type", json!("array")),
    ] {
        let mut bad = schema.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(!matches_child(&exits, &bad), "{path}");
    }
    let mut extra = schema;
    extra["items"]["properties"]["hidden"] = json!({"type":"string"});
    assert!(!matches_child(&exits, &extra));
}

#[test]
fn changed_or_incomplete_snapshot_cannot_finish_a_nested_read() {
    assert!(snapshot_page("same", "same", true, true).is_ok());
    assert!(snapshot_page("same", "same", false, false).is_ok());
    for (first, next, has_cursor, has_continuation) in [
        ("old", "new", true, true),
        ("", "", false, false),
        ("same", "same", true, false),
        ("same", "same", false, true),
    ] {
        assert!(snapshot_page(first, next, has_cursor, has_continuation).is_err());
    }
}
