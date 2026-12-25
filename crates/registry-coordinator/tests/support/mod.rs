// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

pub mod failed_fixture;
#[cfg(feature = "postgres-test")]
pub mod messaging;
#[cfg(feature = "postgres-test")]
pub mod operator_http;
#[cfg(feature = "postgres-test")]
pub mod postgres_tool;
#[cfg(feature = "postgres-test")]
pub mod scheduling;

use std::{collections::BTreeMap, net::SocketAddr, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_coordinator::adapters::{AuthorizationConfig, ConnectionConfig, RuntimeConfig};
use registry_coordinator::runtime::{BregConnectionConfig, MessagingConnectionConfig};
use registry_platform_config::{
    EnvironmentSecretProviderConfig, FileSecretProviderConfig, SecretProvidersConfig,
    SecretReference,
};
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_testing::{fixtures, TestActorKind, TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use url::Url;

pub const RECORD: &str = "00000000-0000-4000-8000-000000000001";
pub const MESSAGE: &str = "00000000-0000-4000-8000-000000000002";
pub const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

/// What Casework signs for one task grant, and when that ends.
pub fn grant_assertion(grant: &str, deadline: i64, subject: &str, resource: &str) -> (String, i64) {
    let now = chrono::Utc::now().timestamp();
    let header =
        URL_SAFE_NO_PAD.encode(json!({"alg":"EdDSA","kid":"fixture","typ":"JWT"}).to_string());
    let payload = URL_SAFE_NO_PAD.encode(
        json!({"iss":"https://casework.example","sub":subject,
        "aud":"urn:example:exchange","iat":now,"exp":now+50,"jti":"fresh-authority",
        "scope":"scheduling:read scheduling:book","registry_actor_kind":"agent",
        "registry_grant_id":grant,"registry_grant_client":"application-reader",
        "registry_grant_resource":resource,"registry_grant_exp":deadline})
        .to_string(),
    );
    let signing = format!("{header}.{payload}");
    let key = PrivateJwk::parse(fixtures::ED25519_PRIVATE_JWK).unwrap();
    (
        format!(
            "{signing}.{}",
            URL_SAFE_NO_PAD.encode(sign(signing.as_bytes(), &key).unwrap())
        ),
        now + 50,
    )
}

pub async fn issuer() -> TestAuthorizationServer {
    let (_, public) = fixtures::ed25519_pair();
    TestAuthorizationServer::builder()
        .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
        .client(
            TestClient::new("case-system")
                .with_public_jwk(public.clone())
                .with_resource("urn:example:messaging")
                .with_actor_kind(TestActorKind::Service)
                .with_service_subject("coordinator-sender"),
        )
        .client(
            TestClient::new("application-reader")
                .with_public_jwk(public)
                .with_resource("urn:example:applications")
                .with_actor_kind(TestActorKind::Service)
                .with_service_subject("coordinator-reader"),
        )
        .start()
        .await
}

/// A free loopback address for a service that a test starts, and the socket
/// that reserves it. Keep the socket until the service answers. While it is
/// bound, the system gives the port to nobody who asks for a free one, so an
/// answer on this address comes from the started service and not from a service
/// of another test. The socket never listens, so Linux still lets the service
/// bind the address by name. Other systems refuse that, so there the
/// reservation ends at once.
pub fn reserve_loopback_port() -> (SocketAddr, Option<tokio::net::TcpSocket>) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let address = socket.local_addr().unwrap();
    (address, cfg!(target_os = "linux").then_some(socket))
}

pub fn private_file(path: &Path, contents: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn config(
    root: &Path,
    issuer: &TestAuthorizationServer,
    breg: &str,
    messaging: &str,
) -> RuntimeConfig {
    private_file(
        &root.join("client-key"),
        fixtures::ED25519_PRIVATE_JWK.as_bytes(),
    );
    let authorization = |client: &str, resource: &str, scope: &str| AuthorizationConfig {
        token_endpoint: Url::parse(&issuer.token_endpoint()).unwrap(),
        client_assertion_audience: issuer.issuer(),
        task_authority: None,
        client_id: client.to_owned(),
        signing_key_ref: SecretReference::parse("secret:file/client-key").unwrap(),
        resource: resource.to_owned(),
        scopes: vec![scope.to_owned()],
    };
    RuntimeConfig {
        posture: None,
        development: None,
        minimum_observation_interval_seconds: registry_platform_yaml::BoundedU32::new(30).unwrap(),
        event_sources: BTreeMap::new(),
        deployment: None,
        secret_providers: SecretProvidersConfig {
            file: Some(FileSecretProviderConfig::new(root.to_path_buf())),
            environment: Some(EnvironmentSecretProviderConfig {}),
        },
        database: registry_platform_config::PooledDatabaseConfig {
            runtime_url_ref: "secret:env/COORDINATOR_TEST_DATABASE_URL".into(),
            migration_url_ref: "secret:env/COORDINATOR_TEST_DATABASE_URL".into(),
            ca_bundle_ref: None,
            transport: None,
            pool: None,
        },
        namespace: format!("coordinator_{}", uuid::Uuid::new_v4().simple()),
        connections: BTreeMap::from([
            (
                "applications".to_owned(),
                ConnectionConfig::Breg(BregConnectionConfig {
                    maximum_concurrent_calls: None,
                    base_url: Url::parse(breg).unwrap(),
                    authorization: authorization(
                        "application-reader",
                        "urn:example:applications",
                        "applications:read",
                    ),
                    profile: "follow-up-reader".to_owned(),
                    result_check_seconds: None,
                    request_link: None,
                }),
            ),
            (
                "notices".to_owned(),
                ConnectionConfig::Messaging(MessagingConnectionConfig {
                    maximum_concurrent_calls: None,
                    base_url: Url::parse(messaging).unwrap(),
                    authorization: authorization(
                        "case-system",
                        "urn:example:messaging",
                        "messaging:send",
                    ),
                }),
            ),
        ]),
    }
}

pub fn write_runtime(path: &Path, config: &RuntimeConfig) {
    let value = config.document().unwrap();
    private_file(path, serde_norway::to_string(&value).unwrap().as_bytes());
}

pub fn record(allowed: bool, email: &str) -> Value {
    json!({"data": {"recordId": RECORD, "revisionId": "1",
        "domainData": {"noticeAllowed": allowed, "email": email}},
        "meta": {"registryId": "applications-registry", "datasetId": "applications", "recordTypeId": "application"}})
}

pub fn submission() -> Value {
    json!({"senderProfile":"transactional", "to":{"email":"person@example.invalid"},
        "template":{"id":"application-follow-up", "version":"1"}, "locale":"en",
        "data":{"applicationReference":RECORD}})
}

pub fn receipt() -> Value {
    json!({"id": MESSAGE, "status":"queued", "links":{"self":format!("/v1/messages/{MESSAGE}"), "cancel":format!("/v1/messages/{MESSAGE}/cancel")}})
}

pub fn project() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/delayed-follow-up")
}
