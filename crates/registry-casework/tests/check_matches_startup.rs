// SPDX-License-Identifier: Apache-2.0
//! `caseworkctl check --runtime-config` and `casework serve` refuse the same
//! runtime documents.

use std::collections::BTreeMap;
use std::path::Path;

use registry_casework::{
    check_runtime, package_inputs, package_limits, RuntimeConfigError, RuntimeError, StartupInputs,
    PACKAGE_COMMAND, POLICY_FILE,
};
use registry_casework_core::CaseworkProject;
use registry_platform_config::{write_package, DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{assert_check_matches_startup, Expressions, Refusals};
use registry_platform_yaml::{Diagnostic, Severity};
use serde_json::{json, Value};

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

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
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/casework");
    let example = products.join("examples/laboratory-report");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let policy = std::fs::read(example.join(POLICY_FILE)).expect("the example policy");
    let project = CaseworkProject::load(example.join(POLICY_FILE)).expect("a valid project");
    let files: BTreeMap<_, _> = package_inputs(&project, &policy)
        .expect("the package files")
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(example.join(&name)).expect("a package file");
            (name, bytes)
        })
        .collect();
    let package = root.join("package");
    write_package(&package, &files, None, &package_limits(), PACKAGE_COMMAND).expect("a package");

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
            let check = check_runtime(&path, Some(&project), filled, DEFAULT_POSTURE);
            let mut found = errors(&check.diagnostics);
            // Startup logs this one and serves the cases that need no file.
            found.remove("casework.runtime.missing-document-store");
            found
        },
    );
}
