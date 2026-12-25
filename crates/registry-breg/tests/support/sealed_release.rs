// SPDX-License-Identifier: Apache-2.0

//! A package of this release restated as another release would have sealed it,
//! had that release generated the same files.

use serde_json::{json, Value};

/// Records `release` in the `manifest` of a published package. The caller
/// writes the manifest and closes the package again.
pub fn record_release(manifest: &mut Value, release: &str) {
    manifest["compiler"]["release"] = json!(release);
}
