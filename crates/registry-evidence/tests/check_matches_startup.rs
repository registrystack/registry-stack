//! `evidence check` and `evidence serve` refuse the same runtime documents.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use registry_evidence::bundle::{evidence_package_limits, BundleError, DeploymentInputs};
use registry_evidence::check::check_runtime_file;
use registry_platform_config::{package, DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use serde_json::{json, Value};

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

/// A startup refusal with a cause and no code, which any refusal of the check
/// answers.
const UNCODED: &str = "a startup refusal without a code";

/// Startup reads a package and a runtime file that nobody can write. The check
/// also accepts a staged copy, so the modes are not part of the comparison.
fn set_modes(path: &Path, directory: u32, file: u32) {
    let is_directory = path.is_dir();
    if is_directory && directory & 0o200 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(directory)).expect("a mode");
    }
    if is_directory {
        for entry in fs::read_dir(path).expect("a package directory") {
            set_modes(&entry.expect("its entry").path(), directory, file);
        }
    }
    let mode = if is_directory { directory } else { file };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("a mode");
}

/// A package directory that can be removed again.
struct Package(PathBuf);

impl Drop for Package {
    fn drop(&mut self) {
        set_modes(&self.0, 0o755, 0o644);
    }
}

fn read_only_copy(source: &Path, target: PathBuf) -> Package {
    let limits = evidence_package_limits();
    let verified = package::verify_package(source, &limits, "evidencectl package")
        .expect("the reference package");
    let files = verified
        .files()
        .filter(|path| !package::is_envelope_file(path))
        .map(|path| {
            (
                path.to_owned(),
                fs::read(source.join(path)).expect("its file"),
            )
        })
        .collect();
    package::write_package(
        &target,
        &files,
        verified.revision(),
        &limits,
        "evidencectl package",
    )
    .expect("a copy");
    set_modes(&target, 0o555, 0o444);
    Package(target)
}

fn has_secret_root(document: &Value) -> bool {
    document["secretProviders"]["file"]["root"]
        .as_str()
        .is_some_and(|root| Path::new(root).is_dir())
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence")
        .canonicalize()
        .expect("the product directory");
    let project =
        products.join("reference/request-adapter/deployment-projects/protected-read-evidence");
    let mut valid = example_document(&project.join("runtime.yaml"));
    let schema = example_document(&products.join("contracts/runtime.schema.yaml"));

    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let package = read_only_copy(&project.join("bundle"), root.join("bundle"));
    valid["package"]["root"] = json!(package.0);
    let secrets = root.join("secrets");
    fs::create_dir(&secrets).expect("a secret root");
    valid["secretProviders"]["file"]["root"] = json!(secrets);

    let write = |document: &Value| {
        let path = write_document(&root, document);
        set_modes(&path, 0o555, 0o444);
        path
    };
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            match DeploymentInputs::load(&path, DEFAULT_POSTURE) {
                Ok(_) => Refusals::new(),
                Err(BundleError::Refused(report)) => refusals(report.diagnostics()),
                // The check does not look for the secret root, which the host
                // that serves has.
                Err(BundleError::Unavailable) if !has_secret_root(document) => Refusals::new(),
                Err(_) => Refusals::from([UNCODED.to_owned()]),
            }
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            let checked = check_runtime_file(&path, filled, DEFAULT_POSTURE).report();
            let mut refused = refusals(checked.diagnostics());
            if filled && !refused.is_empty() {
                refused.insert(UNCODED.to_owned());
            }
            refused
        },
    );
}
