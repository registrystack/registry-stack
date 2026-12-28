//! `registry-session check` and the start of `registry-session` refuse the same
//! runtime documents. Both read the file with one function; what can differ is
//! which rules the check defers for an expression it did not fill.

use std::path::Path;

use registry_platform_posture::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use registry_session::config::{check_runtime, RuntimeConfig};
use serde_json::Value;

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/platform");
    let valid = example_document(&products.join("examples/session/runtime.yaml"));
    let schema =
        example_document(&products.join("generated/session-runtime/session-runtime.schema.json"));
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let write = |document: &Value| write_document(&root, document);
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            match RuntimeConfig::load(&path, DEFAULT_POSTURE) {
                Ok(_) => Refusals::new(),
                Err(error) => refusals(&error.diagnostics),
            }
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            refusals(&check_runtime(&path, filled, DEFAULT_POSTURE).diagnostics)
        },
    );
}
