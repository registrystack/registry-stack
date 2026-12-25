// SPDX-License-Identifier: Apache-2.0

//! A package of this release restated as an earlier release would have sealed
//! it. The release decides the form of the OpenAPI document, so a package
//! that records an earlier release and holds the form of this one is refused.

use std::path::Path;

use registry_platform_canonical_json::canonicalize_json;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

/// Records `release` in the `manifest` of the package published at `root` and
/// writes the OpenAPI document in the form of that release. The caller writes
/// the manifest and closes the package again.
pub fn record_release(root: &Path, manifest: &mut Value, release: &str) {
    manifest["compiler"]["release"] = json!(release);
    if !seals_openapi_before_v063(release) {
        return;
    }
    let entry = manifest["files"]
        .as_array_mut()
        .expect("the manifest lists its files")
        .iter_mut()
        .find(|entry| entry["role"] == "generated_openapi")
        .expect("the package holds an OpenAPI document");
    let path = root.join(entry["path"].as_str().expect("the entry names its file"));
    let mut document = serde_json::from_slice(&std::fs::read(&path).expect("the document reads"))
        .expect("the document parses");
    restore_openapi_before_v063(&mut document);
    let bytes = canonicalize_json(&document).expect("the document canonicalizes");
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    entry["size"] = json!(bytes.len());
    entry["sha256"] = json!(format!("sha256:{digest}"));
    std::fs::write(&path, bytes).expect("the document writes");
}

/// Whether `release` seals the OpenAPI document without what v0.63.0 added.
pub fn seals_openapi_before_v063(release: &str) -> bool {
    let mut parts = release
        .split('.')
        .map(|part| part.parse::<u64>().expect("a release has three numbers"));
    (parts.next(), parts.next()) < (Some(0), Some(63))
}

/// Takes out of the document what v0.63.0 added. The tests state the earlier
/// form themselves, so that they notice a mistake of the product in it.
pub fn restore_openapi_before_v063(document: &mut Value) {
    // A project without a metadata surface has the same document in both forms.
    if document
        .pointer("/components/schemas/RegistryMetadata")
        .is_none()
    {
        return;
    }
    document
        .pointer_mut("/components/schemas/RegistryMetadata/properties/actions/items/properties")
        .and_then(Value::as_object_mut)
        .expect("the document describes the Actions in the registry metadata")
        .remove("continuesFrom")
        .expect("this release describes the earlier revisions of an Action");
    document["paths"]["/v1/registry"]["get"]["responses"]["503"]["description"] =
        json!("Authentication key material is unavailable.");
}
