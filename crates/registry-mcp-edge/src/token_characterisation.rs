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
use registry_platform_authcommon::{FailedCheck, RefusalClass, RefusalNote};
use registry_platform_config::{
    DeclaredPosture, LoadedRuntimeConfig, Posture, PostureSource, RuntimeConfigLoader,
    RuntimeEnvelope, SecretProvidersConfig,
};
use registry_platform_oidc::{ActorKind, CallerRefusal, OidcError};
use registry_platform_testing::{
    assert_token_refusal, ClaimValue, Configuration, FixtureCase, Observation, Outcome, Stage,
    TokenCorpus, TokenFixture, TokenSigner,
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

fn load_config(
    home: &std::path::Path,
    case: &FixtureCase,
    posture: Posture,
) -> LoadedRuntimeConfig<CorpusDoc> {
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
    let scope_claim = scope_claim(case);
    if scope_claim == "scp" {
        entry.push_str("      scopeClaim: scp\n");
    }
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
            posture,
            source: PostureSource::Flag,
        },
    )
    .parse_str::<CorpusDoc>(&yaml, |_| None)
    .unwrap_or_else(|error| panic!("corpus config loads: {:?}", error.diagnostics()))
}

fn scope_claim(case: &FixtureCase) -> &'static str {
    if case.configuration == Configuration::Recipe && case.fixture.claims.contains_key("scp") {
        "scp"
    } else {
        "scope"
    }
}

/// Select the public answer from the verified refusal or the fixture's
/// edge-specific checks. No response status or extension chooses the golden.
fn expected_refusal(
    case: &FixtureCase,
    posture: Posture,
    issuer_refusal: Option<&CallerRefusal>,
) -> Option<(FailedCheck, &'static str, Outcome)> {
    if let Some(refusal) = issuer_refusal {
        let check = refusal.failed_check();
        let key = if matches!(refusal.error, OidcError::DevelopmentAssertion) {
            "development-marked-token"
        } else {
            match check.class() {
                RefusalClass::Credential => "not-a-jwt",
                RefusalClass::Admission => "actor-kind-malformed",
                RefusalClass::Unavailable => "key-set-unreachable",
            }
        };
        return Some((check, key, Outcome::refused_by(&refusal.error)));
    }
    let claims = &case.fixture.claims;
    if posture == Posture::Production && claims.contains_key("registry_posture") {
        return Some((
            FailedCheck::TaskGrantClaims,
            "development-marked-token",
            Outcome::Refused(Stage::Claims),
        ));
    }
    if claims.contains_key("act") || claims.contains_key("may_act") {
        return Some((
            FailedCheck::Delegation,
            "not-a-jwt",
            Outcome::Refused(Stage::Claims),
        ));
    }
    if case.fixture.read_scope(scope_claim(case)).is_none() {
        return Some((
            FailedCheck::Scope,
            "scope-missing",
            Outcome::Refused(Stage::Scope),
        ));
    }
    None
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

async fn observe(home: &std::path::Path, case: &FixtureCase, posture: Posture) -> Observation {
    let loaded = load_config(home, case, posture);
    let doc = loaded.config;
    let witness = loaded.development.as_ref();
    let posture = loaded.posture.posture();
    let secrets = doc
        .secret_providers
        .resolver(witness)
        .expect("secret resolver");
    let entries = doc
        .resource_server
        .build_issuer_entries(&secrets, witness)
        .await
        .expect("issuer entries build");
    let options = doc
        .resource_server
        .options(
            witness,
            "Token characterisation",
            "principal-v1",
            "client-v1",
        )
        .expect("options");
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![5; 32]))
        .expect("audit profile")
        .key_hasher();
    let server = match ResourceServer::new_with_posture(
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
        posture,
    ) {
        Ok(server) => Arc::new(server),
        Err(ResourceServerError::Resource) => return Outcome::None.into(),
        Err(error) => panic!("the resource server builds: {error:?}"),
    };
    let router = Router::new()
        .route("/mcp", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&server),
            require_caller,
        ))
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
        .layer(registry_platform_httpsec::posture_mark(posture));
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
    let verdict = server.issuer_set().verify(token).await;
    if let Some((check, key, outcome)) = expected_refusal(case, posture, verdict.as_ref().err()) {
        assert_eq!(
            response
                .extensions()
                .get::<RefusalNote>()
                .map(|note| note.check),
            Some(check),
            "{} / {posture:?}",
            case.fixture.id,
        );
        let mut golden: Value =
            serde_json::from_str(include_str!("../tests/golden/refusals.json")).expect("golden");
        if key == "scope-missing" {
            // The corpus requires its authored fallback scope. The golden's
            // dedicated router requires test:read.
            let challenge = &mut golden[key]["headers"]["www-authenticate"];
            *challenge = Value::from(challenge.as_str().expect("golden scope challenge").replace(
                "scope=\"test:read\"",
                &format!("scope=\"{PLACEHOLDER_SCOPE}\""),
            ));
        }
        assert_token_refusal(
            response,
            &golden[key],
            posture,
            check.as_str(),
            &case.fixture.id,
        )
        .await;
        return outcome.into();
    }
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{} / {posture:?}",
        case.fixture.id
    );
    let caller = verdict.expect("the edge admitted a verified caller");
    Observation::admitted(
        Some("resourceServer"),
        caller.kind.kind().map(ActorKind::as_str),
        false,
    )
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
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let report = corpus
            .run_product_in_posture(
                "mcp-edge",
                &signer,
                ISSUER,
                RESOURCE,
                posture,
                |case| async move { observe(home, &case, posture).await },
            )
            .await
            .expect("the corpus runs");
        report.print_counts(posture);
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}
