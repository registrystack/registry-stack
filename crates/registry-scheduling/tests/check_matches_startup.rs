// SPDX-License-Identifier: Apache-2.0
//! `schedulingctl check --runtime-config` and `scheduling serve` refuse the same
//! runtime documents.

use std::collections::BTreeMap;
use std::path::Path;

use registry_platform_config::write_package;
use registry_platform_testing::{assert_check_matches_startup, Expressions, Refusals};
use registry_platform_yaml::{Diagnostic, Severity};
use registry_scheduling::config::{
    check_runtime, package_limits, RuntimeConfigError, DEFAULT_POSTURE, PACKAGE_COMMAND,
};
use registry_scheduling::runtime::{RuntimeError, StartupInputs};
use registry_scheduling_core::{SchedulingPolicy, AUTHORED_POLICY_FILE};
use serde_json::{json, Value};

/// The codes `diagnostics` refuse with. The check reads the project in place
/// of the package, so what startup finds in the package is left out.
fn errors(diagnostics: &[Diagnostic]) -> Refusals {
    diagnostics
        .iter()
        .filter(|found| found.severity == Severity::Error && !found.path.starts_with("/package"))
        .map(|found| found.code.clone())
        .collect()
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/scheduling");
    let example = products.join("examples/standalone-exact-time");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let policy = std::fs::read(example.join(AUTHORED_POLICY_FILE)).expect("the example policy");
    let files = BTreeMap::from([(AUTHORED_POLICY_FILE.to_owned(), policy.clone())]);
    let package = root.join("package");
    write_package(&package, &files, None, &package_limits(), PACKAGE_COMMAND).expect("a package");
    let policy = SchedulingPolicy::read(AUTHORED_POLICY_FILE, &policy)
        .expect("the example policy is valid")
        .value;

    let runtime = std::fs::read_to_string(example.join("runtime.example.yaml")).expect("example");
    #[allow(
        clippy::disallowed_methods,
        reason = "the test reads a committed example to build its input; it reads no operator configuration"
    )]
    let mut valid: Value = serde_norway::from_str(&runtime).expect("the example runtime");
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
                Err(RuntimeError::Config(
                    RuntimeConfigError::Package(_) | RuntimeConfigError::PackageDigest(_),
                )) => Refusals::new(),
                Err(RuntimeError::Config(error)) => Refusals::from([error.code().to_owned()]),
                Err(error) => panic!("no refusal of the document: {error}"),
            }
        },
        |document, expressions| {
            write(document);
            let filled = expressions == Expressions::Filled;
            errors(&check_runtime(&path, Some(&policy), filled, DEFAULT_POSTURE).diagnostics)
        },
    );
}
