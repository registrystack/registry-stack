// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]
use serde_json::Value;
use std::{fs, path::Path};
#[test]
fn checked_in_formats_are_closed_and_current() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/generated/authoring");
    for (name, bytes) in registry_flow_core::schema::documents().unwrap() {
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["additionalProperties"], false);
        for k in ["apiVersion", "kind"] {
            assert!(v["properties"][k]["const"].is_string());
            assert!(v["required"].as_array().unwrap().iter().any(|a| a == k));
        }
        let expected = fs::read(dir.join(&name)).unwrap();
        assert!(bytes == expected, "regenerate {name}");
    }
}
