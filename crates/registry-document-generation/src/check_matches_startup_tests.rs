//! `registry-document-generation check --runtime-config` and `registry-document-generation serve` refuse
//! the same runtime documents.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use registry_platform_testing::{
    access_token_test_key, assert_check_matches_startup, example_document, jwks_from_private_jwk,
    refusals, write_document, Expressions, Refusals,
};
use serde_json::{json, Value};

use crate::runtime::{check_runtime_package, CheckPackage, DEFAULT_POSTURE};
use crate::server::load_service;

/// A startup refusal with a cause and no code, which any refusal of the check
/// answers.
const UNCODED: &str = "a startup refusal without a code";

/// What startup refuses because the host lacks it. The check does not look for
/// a secret, a key set or a package that is not there.
const MISSING_ON_THE_HOST: [&str; 4] = [
    "the referenced secret is unavailable",
    "signing keys could not be loaded; check the issuer and configured JWKS source",
    "callContext.jwksSource.documentRef could not be loaded",
    "does not exist or cannot be read; build a package",
];

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/document-generation")
        .canonicalize()
        .expect("the product directory");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let secrets = root.join("secrets");
    std::fs::create_dir(&secrets).expect("a secret root");
    let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
    let key_set = secrets.join("jwks.json");
    std::fs::write(&key_set, jwks_from_private_jwk(&key).to_string()).expect("a key set");
    std::fs::set_permissions(&key_set, std::fs::Permissions::from_mode(0o600))
        .expect("a private file");

    let mut valid = example_document(&products.join("examples/runtime.yaml"));
    valid["package"]["root"] = json!(products.join("bundles/certificate"));
    valid["secretProviders"]["file"]["root"] = json!(secrets);
    valid["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] =
        json!({"type": "static", "documentRef": "secret:file/jwks.json"});
    // Startup opens the audit destination last. On standard output no change
    // makes it create a directory.
    valid["audit"] = json!({"destination": "stdout"});
    let schema = example_document(&products.join("schemas/runtime.schema.json"));

    let write = |document: &Value| write_document(&root, document);
    let runtime = tokio::runtime::Runtime::new().expect("an async runtime");
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            let Err(problem) = runtime.block_on(load_service(&path, DEFAULT_POSTURE)) else {
                return Refusals::new();
            };
            let missing = |cause: &&str| problem.detail.contains(cause);
            if !problem.diagnostics.is_empty() {
                refusals(&problem.diagnostics)
            } else if MISSING_ON_THE_HOST.iter().any(missing) {
                Refusals::new()
            } else {
                Refusals::from([UNCODED.to_owned()])
            }
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            let checked = check_runtime_package(
                &path,
                filled,
                None,
                CheckPackage::Configured,
                DEFAULT_POSTURE,
            );
            let mut refused = refusals(&checked.diagnostics);
            if filled && !refused.is_empty() {
                refused.insert(UNCODED.to_owned());
            }
            refused
        },
    );
}
