// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::definition::Definition;
use serde_json::Value;

/// The review request and each Transform producing it retain the schema's
/// description. Reconstruct the earlier bytes for the original digest check.
pub fn with_previous_description(definition: &Definition, snapshot: &str, copies: usize) -> String {
    let frozen: Value = serde_json::from_str(snapshot).unwrap();
    let description = &frozen["workflow"]["functions"]["review-request"]["output"]["$defs"]
        ["ReviewWork"]["description"];
    assert!(description.is_string());
    let current = format!(r#""description":{description}"#);
    assert_eq!(snapshot.matches(&current).count(), copies);
    let previous = serde_json::json!(
        "The piece of a producer's work a request is for: one step of one procedure,\n\
        asked in one round. Procedures that share a policy ask about the same\n\
        subject without replacing each other's requests. A provider compares the\n\
        parts and gives them no other meaning."
    );
    let earlier = snapshot.replace(&current, &format!(r#""description":{previous}"#));
    for stored in [snapshot, &earlier] {
        let restored = Definition::from_snapshot(stored).unwrap();
        assert_eq!(restored.digest, definition.digest);
        assert_eq!(restored.snapshot().unwrap(), stored);
    }
    earlier
}
