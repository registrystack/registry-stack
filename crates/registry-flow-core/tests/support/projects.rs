// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};

pub fn path(name: &str) -> PathBuf {
    let base = match name {
        "office" | "notify" | "documents" => "tests/fixtures",
        "permit-timed" => "../../products/flow/starters",
        _ => "../../products/flow/examples",
    };
    Path::new(env!("CARGO_MANIFEST_DIR")).join(base).join(name)
}
