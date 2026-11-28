// SPDX-License-Identifier: Apache-2.0

//! Characterises which identity-provider tokens the MCP edge's real caller
//! authentication admits, against the token fixture corpus in
//! `products/platform/conformance/tokens`.
//!
//! Each row builds a `ResourceServerConfig` with an `issuers` map, loads it
//! through the shared runtime loader, builds a `ResourceServer` over the
//! issuer set, mounts the `require_caller` layer the edge router applies, and
//! sends the fixture as a bearer credential.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    routing::post,
    Router,
};
use registry_platform_audit::AuditProfile;
use registry_platform_config::{
    DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
    SecretProvidersConfig,
};
use registry_platform_oidc::ActorKind;
use registry_platform_testing::{
    ClaimValue, Configuration, FixtureCase, Outcome, TokenCorpus, TokenFixture, TokenSigner,
};
use serde::Deserialize;
use serde_json::Value;
use tower::ServiceExt;
use zeroize::Zeroizing;

use crate::{
    config::ResourceServerConfig, inbound::require_caller, AccessTokenAlgorithm, RateLimitOptions,
    ResourceServer, ResourceServerError, TokenBucketOptions,
};

const ISSUER: &str = "https://issuer.example.test";
const RESOURCE: &str = "https://gateway.example.test/mcp";
const KEY_FILE: &str = "issuer-keys.json";
const PLACEHOLDER_CLIENT: &str = "journey-app";
const PLACEHOLDER_SCOPE: &str = "records:get";

const ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/platform/edge-corpus/v1alpha1",
    kind: "EdgeCorpusConfig",
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CorpusDoc {
    secret_providers: SecretProvidersConfig,
    resource_server: ResourceServerConfig,
}

fn literal(fixture: &TokenFixture, claim: &str) -> Option<String> {
    match fixture.claims.get(claim) {
        Some(ClaimValue::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

/// The client the token names, read the way the verifier reads it.
fn client_of(fixture: &TokenFixture) -> Option<String> {
    literal(fixture, "azp").or_else(|| literal(fixture, "client_id"))
}

fn kind_name(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Human => "human",
        ActorKind::Agent => "agent",
        ActorKind::Service => "service",
    }
}

/// The algorithm the fixture declares, when the edge can be configured with
/// it. A symmetric or absent algorithm leaves the edge on RS256, which then
/// refuses the token at the algorithm check.
fn algorithm_of(fixture: &TokenFixture) -> AccessTokenAlgorithm {
    match fixture.header.as_ref().map(|header| header.alg.as_str()) {
        Some("ES256") => AccessTokenAlgorithm::ES256,
        Some("EdDSA") => AccessTokenAlgorithm::EdDSA,
        _ => AccessTokenAlgorithm::RS256,
    }
}

fn algorithm_name(alg: AccessTokenAlgorithm) -> &'static str {
    match alg {
        AccessTokenAlgorithm::RS256 => "RS256",
        AccessTokenAlgorithm::RS384 => "RS384",
        AccessTokenAlgorithm::ES256 => "ES256",
        AccessTokenAlgorithm::ES384 => "ES384",
        AccessTokenAlgorithm::EdDSA => "EdDSA",
    }
}

fn load_config(home: &std::path::Path, case: &FixtureCase) -> CorpusDoc {
    let fixture = &case.fixture;
    let client = client_of(fixture);
    let recipe = case.configuration == Configuration::Recipe;
    let listed_client = client.as_deref().unwrap_or(PLACEHOLDER_CLIENT);
    let jwt_typed = fixture
        .header
        .as_ref()
        .and_then(|header| header.typ.as_deref())
        .is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"));
    let mut entry = String::new();
    if case.configuration == Configuration::JwtAccepted || (recipe && jwt_typed) {
        entry.push_str("      accessTokenType: JWT\n");
    }
    let scope_claim = if recipe && fixture.claims.contains_key("scp") {
        entry.push_str("      scopeClaim: scp\n");
        "scp"
    } else {
        "scope"
    };
    if let Some(kind) = case.declared_kind {
        let kind = kind_name(kind);
        match &client {
            Some(client) => {
                entry.push_str(&format!(
                    "      clientActorKinds:\n        {client}: {kind}\n"
                ));
            }
            None => entry.push_str(&format!("      actorKind: {kind}\n")),
        }
    }
    let required_scope = fixture
        .read_scope(scope_claim)
        .unwrap_or_else(|| PLACEHOLDER_SCOPE.to_owned());
    let alg = algorithm_name(algorithm_of(fixture));
    let yaml = format!(
        "apiVersion: {}\nkind: {}\nsecretProviders:\n  file:\n    root: {}\nresourceServer:\n  resource: {RESOURCE}\n  requiredScopes: [{required_scope}]\n  issuers:\n    main:\n      issuer: {}\n      audience: {}\n      jwksSource:\n        type: static\n        documentRef: secret:file/{KEY_FILE}\n      algorithms: [{alg}]\n      allowedClients: [{listed_client}]\n{entry}",
        ENVELOPE.api_version,
        ENVELOPE.kind,
        home.display(),
        case.issuer,
        case.audience,
    );
    RuntimeConfigLoader::new(
        ENVELOPE,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .parse_str::<CorpusDoc>(&yaml, |_| None)
    .unwrap_or_else(|error| panic!("corpus config loads: {:?}", error.diagnostics()))
    .config
}

/// A static key document admits RSA and EC keys only, so the corpus's EdDSA
/// key is left out.
fn static_key_document(signer: &TokenSigner) -> String {
    let mut keys = signer.public_key_set();
    keys["keys"]
        .as_array_mut()
        .expect("a key set lists keys")
        .retain(|key| key["kty"] != "OKP");
    keys.to_string()
}

async fn observe(home: &std::path::Path, case: &FixtureCase) -> Outcome {
    let doc = load_config(home, case);
    let secrets = doc
        .secret_providers
        .resolver(None)
        .expect("secret resolver");
    let entries = doc
        .resource_server
        .build_issuer_entries(&secrets, None)
        .await
        .expect("issuer entries build");
    let options = doc
        .resource_server
        .options(None, "Token characterisation", "principal-v1", "client-v1")
        .expect("options");
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![5; 32]))
        .expect("audit profile")
        .key_hasher();
    let server = match ResourceServer::new(
        &options,
        entries,
        hasher,
        RateLimitOptions {
            per_principal: TokenBucketOptions {
                requests_per_minute: 60,
                burst: 1000,
            },
            per_client: TokenBucketOptions {
                requests_per_minute: 60,
                burst: 1000,
            },
        },
    ) {
        Ok(server) => Arc::new(server),
        Err(ResourceServerError::Resource) => return Outcome::None,
        Err(error) => panic!("the resource server builds: {error:?}"),
    };
    let router = Router::new().route("/mcp", post(|| async { "ok" })).layer(
        axum::middleware::from_fn_with_state(Arc::clone(&server), require_caller),
    );
    let token = case.token.expose();
    let response = router
        .oneshot(
            Request::post("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let failed_check = response
        .extensions()
        .get::<registry_platform_authcommon::RefusalNote>()
        .map(|note| note.check);
    let verdict = server.issuer_set().verify(token).await;
    match (response.status(), verdict) {
        (StatusCode::OK, Ok(_)) => Outcome::Admitted(None),
        (StatusCode::OK, Err(_)) => panic!("the edge admitted a token its verifier refused"),
        (_, Err(refusal)) => Outcome::refused_by(&refusal.error),
        (StatusCode::FORBIDDEN, Ok(_)) => match failed_check {
            Some(registry_platform_authcommon::FailedCheck::TokenClient) => {
                "refused/client".parse().expect("result value")
            }
            Some(registry_platform_authcommon::FailedCheck::ActorKind) => {
                "refused/actor-kind".parse().expect("result value")
            }
            Some(registry_platform_authcommon::FailedCheck::Scope) => {
                "refused/scope".parse().expect("result value")
            }
            _ => "refused/claims".parse().expect("result value"),
        },
        (StatusCode::UNAUTHORIZED, Ok(_)) => "refused/claims".parse().expect("result value"),
        (StatusCode::SERVICE_UNAVAILABLE, Ok(_)) => {
            "refused/unavailable".parse().expect("result value")
        }
        (status, Ok(_)) => panic!("the edge answered the unexpected status {status}"),
    }
}

struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir")
            .join(format!("mcp-edge-corpus-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn caller_authentication_matches_the_token_corpus() {
    use std::os::unix::fs::PermissionsExt as _;

    let corpus = TokenCorpus::load().expect("the token corpus loads");
    let signer = TokenSigner::new();
    let scratch = ScratchDir::new();
    let key_file = scratch.0.join(KEY_FILE);
    std::fs::write(&key_file, static_key_document(&signer)).expect("write key set");
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
        .expect("owner-only key file");
    let home = &scratch.0;
    let report = corpus
        .run_product_async("mcp-edge", &signer, ISSUER, RESOURCE, |case| async move {
            observe(home, &case).await
        })
        .await
        .expect("the corpus runs");
    assert!(
        report.rows.iter().any(|row| row.observed.is_some()),
        "no row ran"
    );
    report.assert_matches();
}
