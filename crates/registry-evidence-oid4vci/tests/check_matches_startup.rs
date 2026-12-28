//! `evidence-oid4vci check` and `evidence-oid4vci serve` refuse the same
//! runtime documents.

use std::path::Path;

use registry_evidence_oid4vci::{
    authorizer::MintResourceServer,
    config::{check_file, DeliveryConfig},
    issuer::EvidenceIssuer,
};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use serde_json::{json, Value};

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

/// The token client's key, as the text its secret file holds.
fn client_key() -> String {
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("a key");
    json!({"kty": key.kty, "crv": key.crv, "alg": key.alg, "kid": "client", "x": key.x, "d": key.d})
        .to_string()
}

/// Build what startup builds from the settings alone. Its refusals carry no
/// code, so each is named after the part that refused.
fn started(config: &DeliveryConfig, client_key: &str) -> Refusals {
    let mut refused = Refusals::new();
    if let Err(error) = EvidenceIssuer::new(config, client_key) {
        refused.insert(format!("the Evidence client: {error}"));
    }
    if let Err(error) = MintResourceServer::from_config(&config.offers) {
        refused.insert(format!("the offer authorizer: {error}"));
    }
    refused
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence");
    let valid = example_document(&products.join("examples/oid4vci-runtime/runtime.yaml"));
    let schema =
        example_document(&products.join("generated/oid4vci-runtime/oid4vci-runtime.schema.json"));
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");
    let write = |document: &Value| write_document(&root, document);
    let client_key = client_key();
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            match DeliveryConfig::load(&path, DEFAULT_POSTURE) {
                Ok(config) => started(&config, &client_key),
                Err(error) => refusals(error.diagnostics()),
            }
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            refusals(&check_file(&path, filled, DEFAULT_POSTURE).diagnostics)
        },
    );
}
