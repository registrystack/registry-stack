// SPDX-License-Identifier: Apache-2.0
//! Run snapshots this version refuses to restore:
//! - [`not_run_owned`]: the review-wait fixture whose review cancel names a
//!   literal request instead of the request the run submitted, as a package
//!   checked by an earlier version could.
//! - [`non_local_workflow_id`]: a synthetic current-ABI snapshot whose
//!   `workflow.id` is mutated to a non-`LocalId` (`Upper_Flow`). v0.59.0 did
//!   not serve non-`LocalId` workflow IDs; this exercises the
//!   `definition.shape` retained-snapshot hold path.
//! - [`circular_reference`]: a `delayed-follow-up` snapshot with an ending whose
//!   schema has a `$ref` that leads back to itself.
use registry_coordinator::{definition::Definition, project};
use serde_json::{json, Value};

/// The restore finding the snapshot from [`not_run_owned`] is refused with.
pub const FINDING: &str = "definition.review-request-not-run-owned";

/// The restore finding the snapshot from [`non_local_workflow_id`] is refused with.
pub const SHAPE_FINDING: &str = "definition.shape";

/// The restore finding the snapshot from [`circular_reference`] is refused with.
pub const CIRCULAR_FINDING: &str = "coordinator.definition.circular-reference";

/// The canonical review-wait snapshot with its review cancel retargeted at a
/// literal request.
pub fn not_run_owned() -> String {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("workflow.yaml"),
        include_str!("../fixtures/review-wait/workflow.yaml"),
    )
    .unwrap();
    std::fs::write(
        root.path().join("functions.rhai"),
        include_str!("../fixtures/review-wait/functions.rhai"),
    )
    .unwrap();
    let snapshot = Definition::load(root.path()).unwrap().snapshot().unwrap();
    let owned = r#""request":{"step":"submit-review","type":"step"}"#;
    assert_eq!(snapshot.matches(owned).count(), 1, "{snapshot}");
    let refused = snapshot.replacen(
        owned,
        r#""request":{"type":"literal","value":{"policy":{"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","id":"application-review","version":"1"},"requestId":"00000000-0000-4000-8000-000000000010","subject":{"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","id":"00000000-0000-4000-8000-000000000001","source":"applications","type":"application","version":"3"},"submissionDigest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}"#,
        1,
    );
    let Err(refusal) = Definition::from_snapshot(&refused) else {
        panic!("a snapshot that cancels a foreign review request restored");
    };
    assert_eq!(refusal.code, FINDING, "{refusal:?}");
    refused
}

/// A synthetic current-ABI snapshot built from a valid `delayed-follow-up`
/// snapshot by changing only `workflow.id` to `Upper_Flow`.
pub fn non_local_workflow_id() -> String {
    let root = tempfile::tempdir().unwrap();
    project::init(root.path(), Some("delayed-follow-up")).unwrap();
    let valid = Definition::load(root.path()).unwrap().snapshot().unwrap();
    let restored = Definition::from_snapshot(&valid)
        .expect("unmutated current-ABI snapshot must restore cleanly");
    assert_eq!(restored.workflow.id, "delayed-follow-up");

    let mut value: Value = serde_json::from_str(&valid).unwrap();
    assert_eq!(value["workflow"]["id"], "delayed-follow-up");
    value["workflow"]["id"] = json!("Upper_Flow");
    let refused =
        String::from_utf8(registry_platform_canonical_json::canonicalize_json(&value).unwrap())
            .unwrap();

    // Confirm only workflow.id changed relative to the valid snapshot.
    let mut roundtrip: Value = serde_json::from_str(&refused).unwrap();
    roundtrip["workflow"]["id"] = json!("delayed-follow-up");
    assert_eq!(
        String::from_utf8(registry_platform_canonical_json::canonicalize_json(&roundtrip).unwrap())
            .unwrap(),
        valid,
        "mutation must change only workflow.id"
    );

    let Err(refusal) = Definition::from_snapshot(&refused) else {
        panic!("a snapshot with non-LocalId workflow.id restored");
    };
    assert_eq!(refusal.code, SHAPE_FINDING, "{refusal:?}");
    assert_eq!(refusal.field.as_deref(), Some("project.id"), "{refusal:?}");
    assert!(
        refusal.message.contains("not a valid local identifier"),
        "{refusal:?}"
    );
    refused
}

/// A `delayed-follow-up` snapshot whose endings have a `$ref` that leads back to
/// itself with the same value.
pub fn circular_reference() -> String {
    let root = tempfile::tempdir().unwrap();
    project::init(root.path(), Some("delayed-follow-up")).unwrap();
    let valid = Definition::load(root.path()).unwrap().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&valid).unwrap();
    for schema in value["workflow"]["outcomes"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        *schema = json!({"anyOf": [{"type": "object"}, {"$ref": "#"}]});
    }
    let refused =
        String::from_utf8(registry_platform_canonical_json::canonicalize_json(&value).unwrap())
            .unwrap();
    let Err(refusal) = Definition::from_snapshot(&refused) else {
        panic!("a snapshot with a circular $ref restored");
    };
    assert_eq!(refusal.code, CIRCULAR_FINDING, "{refusal:?}");
    refused
}
