//! `evidence-oid4vp check` and `evidence-oid4vp serve` refuse the same runtime
//! documents.

#[path = "common/mod.rs"]
mod common;

use std::path::Path;

use common::{canonical_tempdir, keys, write_secret, Options};
use registry_evidence_oid4vp::{
    config::{check_file, Oid4vpConfig},
    service::VerifierService,
};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use registry_platform_yaml::Diagnostic;
use serde_json::{json, Value};

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

/// Whether startup says that a secret, a certificate or a key set is absent or
/// unusable, which the offline check does not read.
fn is_about_material(refusal: &Diagnostic) -> bool {
    refusal.path.ends_with("Ref") || refusal.path == "/secretProviders/file/root"
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence");
    let directory = canonical_tempdir();
    let secrets = directory.path().join("secrets");
    std::fs::create_dir(&secrets).expect("a secret root");
    // No audit key: startup then stops before it creates the audit file, at
    // the last rule it has.
    let keys = keys(&Options::default());
    write_secret(&secrets, "verifier-chain.pem", keys.chain_pem.as_bytes());
    write_secret(
        &secrets,
        "verifier-signing.jwk.json",
        keys.private_jwk.as_bytes(),
    );
    write_secret(
        &secrets,
        "verifier-did-signing.jwk.json",
        keys.did_jwk.as_bytes(),
    );
    let key_set = json!({"keys": [keys.registered_public]}).to_string();
    write_secret(&secrets, "issuer-jwks.json", key_set.as_bytes());

    let mut valid = example_document(&products.join("examples/oid4vp-runtime/runtime.yaml"));
    valid["secretProviders"]["file"]["root"] = json!(secrets);
    for role in ["applicantTokens", "evidenceCredentials"] {
        valid[role]["issuers"]["primary"]["jwksSource"] =
            json!({"type": "static", "documentRef": "secret:file/issuer-jwks.json"});
    }
    let schema =
        example_document(&products.join("generated/oid4vp-runtime/oid4vp-runtime.schema.json"));

    let root = directory.path();
    let write = |document: &Value| write_document(root, document);
    let runtime = tokio::runtime::Runtime::new().expect("an async runtime");
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            let config = match Oid4vpConfig::load(&path, DEFAULT_POSTURE) {
                Ok(config) => config,
                Err(error) => return refusals(error.diagnostics()),
            };
            // A key set that is not static is fetched from its issuer.
            if ["applicantTokens", "evidenceCredentials"]
                .iter()
                .any(|role| document[role]["issuers"]["primary"]["jwksSource"]["type"] != "static")
            {
                return Refusals::new();
            }
            let error = runtime
                .block_on(VerifierService::load(config))
                .expect_err("startup stops at the absent audit key");
            if is_about_material(error.diagnostic()) {
                return Refusals::new();
            }
            refusals(std::slice::from_ref(error.diagnostic()))
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            refusals(&check_file(&path, filled, DEFAULT_POSTURE).diagnostics)
        },
    );
}
