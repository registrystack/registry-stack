// SPDX-License-Identifier: Apache-2.0
//! `messagingctl check --runtime-config` and `messaging serve` refuse the same
//! runtime documents.

use std::path::Path;

use registry_messaging::config::{check_runtime_file, CheckedAgainst, DEFAULT_POSTURE};
use registry_messaging::package::{package_inputs, write_package_inputs};
use registry_messaging::runtime::{RuntimeError, StartupInputs};
use registry_platform_testing::{assert_check_matches_startup, Expressions, Refusals};
use registry_platform_yaml::{Diagnostic, Severity};
use serde_json::{json, Value};

fn errors(diagnostics: &[Diagnostic]) -> Refusals {
    diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/messaging");
    let starter = products.join("examples/starter");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let inputs = package_inputs(&starter).expect("the starter's package files");
    write_package_inputs(&root.join("package"), &inputs, None).expect("the starter package");

    let example = std::fs::read_to_string(starter.join("runtime.example.yaml")).expect("example");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test reads a committed example to build its input; it reads no operator configuration"
    )]
    let mut valid: Value = serde_norway::from_str(&example).expect("the example runtime");
    valid["package"]["root"] = json!(root.join("package"));
    let schema = std::fs::read(products.join("generated/runtime/runtime.schema.json"))
        .expect("the published schema");
    let schema: Value = serde_json::from_slice(&schema).expect("the published schema is JSON");

    let path = root.join("runtime.yaml");
    let write = |document: &Value| {
        std::fs::write(&path, document.to_string()).expect("the runtime document");
    };
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            write(document);
            match StartupInputs::load(&path, DEFAULT_POSTURE) {
                Ok(_) => Refusals::new(),
                Err(RuntimeError::ConfigurationRefused(report)) => errors(report.diagnostics()),
                Err(RuntimeError::Config(error)) => Refusals::from([error.code().to_owned()]),
                Err(error) => panic!("no refusal of the document: {error}"),
            }
        },
        |document, expressions| {
            write(document);
            let check = check_runtime_file(
                &path,
                CheckedAgainst::NamedPackage,
                expressions == Expressions::Filled,
                DEFAULT_POSTURE,
            );
            errors(&check.diagnostics)
        },
    );
}
