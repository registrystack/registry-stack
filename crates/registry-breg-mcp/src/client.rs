// SPDX-License-Identifier: Apache-2.0

//! One maintained BReg client carrying the edge's opaque per-call authorization.

use std::{future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig};
use registry_mcp_edge::ProviderAuthorization;
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
use registry_platform_httputil::PeerPolicy;
use url::Url;

tokio::task_local! {
    /// Opaque per-call authorization scoped to a single gateway request future.
    /// Restored on every poll exit so concurrent calls never share credentials.
    static CALL_AUTHORIZATION: ProviderAuthorization;
}

/// Token provider attached once to the shared BReg client. Reads only the
/// active call's opaque `ProviderAuthorization` and fails closed outside a scope.
struct TaskScopedAuthorization;

#[async_trait]
impl TokenProvider for TaskScopedAuthorization {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        let authorization = CALL_AUTHORIZATION
            .try_with(Clone::clone)
            .map_err(|_| TokenError::Unavailable)?;
        authorization.bearer_token().await
    }
}

#[derive(Clone)]
pub(crate) struct BRegClientFactory {
    client: Arc<BaseRegistryClient>,
}

impl BRegClientFactory {
    pub(crate) fn new(
        base_url: Url,
        attempt_timeout: Duration,
        peer_policy: PeerPolicy,
    ) -> Result<Self, ClientFactoryError> {
        if attempt_timeout.is_zero() {
            return Err(ClientFactoryError);
        }
        let client = BaseRegistryClient::new(
            authorized(BaseRegistryClientConfig::new(base_url, peer_policy))
                .with_attempt_timeout(attempt_timeout)
                // The gateway owns same-key recovery. Client retries stacked under
                // a host retry would multiply an interactive turn and obscure an
                // uncertain mutation result.
                .with_maximum_mutation_retries(0),
        )
        .map_err(|_| ClientFactoryError)?;
        Ok(Self {
            client: Arc::new(client),
        })
    }

    /// Run one gateway operation with a trace-scoped view of the shared BReg
    /// client, bound exclusively to `authorization` for the duration of the call.
    pub(crate) async fn scope<F, Fut>(
        &self,
        authorization: ProviderAuthorization,
        trace: Option<&TraceContext>,
        operation: F,
    ) -> Fut::Output
    where
        F: FnOnce(BaseRegistryClient) -> Fut,
        Fut: Future,
    {
        let client = self.client.with_trace_context(trace);
        CALL_AUTHORIZATION
            .scope(authorization, operation(client))
            .await
    }
}

/// The only point where a credential reaches the maintained BReg client. The
/// attached provider reads only the edge's opaque per-call authorization from
/// the current call's task-local scope and exposes no bearer or text constructor.
#[allow(clippy::disallowed_methods)]
fn authorized(config: BaseRegistryClientConfig) -> BaseRegistryClientConfig {
    config.with_token_provider(Arc::new(TaskScopedAuthorization))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the BReg provider client configuration is invalid")]
pub(crate) struct ClientFactoryError;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_gateway_client_accepts_a_marked_registry_only_in_development() {
        use registry_mcp_edge::{
            AuthorizationFactory, Delegation, DelegationOptions, VerifiedCaller,
        };
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
        use registry_platform_testing::{
            ExchangeProfile, TestActorKind, TestAuthorizationServer, TestClient,
        };

        const RESOURCE: &str = "https://gateway.example.test/mcp";
        const AUDIENCE: &str = "urn:breg:citizen-address-correction";
        const SCOPE: &str = "address-correction:self";
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es384).unwrap();
        let auth = TestAuthorizationServer::builder()
            .client(
                TestClient::new("gateway")
                    .with_public_jwk(key.public())
                    .with_resource(AUDIENCE)
                    .with_resource(RESOURCE)
                    .with_actor_kind(TestActorKind::Agent)
                    .with_service_subject("6f1c2d8e-3b4a-4e59-9c7d-2a8b5e0f1d34"),
            )
            .client(TestClient::new("chat-host").with_resource(RESOURCE))
            .exchange_profile(ExchangeProfile::Conformant)
            .start()
            .await;
        let tokens = Delegation::new(DelegationOptions {
            token_endpoint: Url::parse(&auth.token_endpoint()).unwrap(),
            client_id: "gateway".to_owned(),
            private_key: key,
            assertion_audience: auth.issuer(),
            gateway_resource: RESOURCE.to_owned(),
            downstream_resource: AUDIENCE.to_owned(),
            downstream_scopes: vec![SCOPE.to_owned()],
            attempt_timeout: Duration::from_secs(2),
            generation: "breg-mcp-v1".to_owned(),
        })
        .unwrap();
        let expires_at = chrono::Utc::now().timestamp() + 300;
        let token = auth.issue_access_token("chat-host", "citizen", RESOURCE, SCOPE, expires_at);
        let caller = VerifiedCaller::for_test(
            &auth.issuer(),
            "citizen",
            "chat-host",
            &token,
            expires_at,
            "principal",
            "client",
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let app = axum::Router::new().fallback(|| async {
            (
                [
                    ("Registry-Posture", "development"),
                    (
                        "traceparent",
                        "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                    ),
                    ("cache-control", "no-store"),
                ],
                axum::Json(serde_json::json!({})),
            )
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for (policy, accepted) in [
            (PeerPolicy::RefuseDevelopmentPeer, false),
            (PeerPolicy::AcceptDevelopmentPeer, true),
        ] {
            let factory =
                BRegClientFactory::new(origin.clone(), Duration::from_secs(2), policy).unwrap();
            let result = factory
                .scope(
                    tokens.authorization(&caller).unwrap(),
                    None,
                    |client| async move { client.registry_metadata(None).await },
                )
                .await;
            if accepted {
                assert!(result.is_ok(), "{:?}", result.err());
            } else {
                assert!(
                    matches!(
                        result,
                        Err(registry_breg_client::BaseRegistryClientError::DevelopmentPeer)
                    ),
                    "{:?}",
                    result.err()
                );
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn task_scoped_authorization_fails_closed_without_an_active_call_scope() {
        assert!(matches!(
            TaskScopedAuthorization.bearer_token().await,
            Err(TokenError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn shared_factory_isolates_concurrent_caller_authorizations_and_reuses_connections() {
        use std::{collections::BTreeSet, net::SocketAddr, sync::Mutex};

        use axum::extract::ConnectInfo;
        use base64::Engine as _;
        use registry_mcp_edge::{
            AuthorizationFactory, Delegation, DelegationOptions, VerifiedCaller,
        };
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
        use registry_platform_testing::{
            ExchangeProfile, TestActorKind, TestAuthorizationServer, TestClient,
        };

        const RESOURCE: &str = "https://gateway.example.test/mcp";
        const AUDIENCE: &str = "urn:breg:citizen-address-correction";
        const SCOPE: &str = "address-correction:self";
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es384).unwrap();
        let auth = TestAuthorizationServer::builder()
            .client(
                TestClient::new("gateway")
                    .with_public_jwk(key.public())
                    .with_resource(AUDIENCE)
                    .with_resource(RESOURCE)
                    .with_actor_kind(TestActorKind::Agent)
                    .with_service_subject("6f1c2d8e-3b4a-4e59-9c7d-2a8b5e0f1d34"),
            )
            .client(TestClient::new("chat-host").with_resource(RESOURCE))
            .exchange_profile(ExchangeProfile::Conformant)
            .start()
            .await;
        let tokens = Delegation::new(DelegationOptions {
            token_endpoint: Url::parse(&auth.token_endpoint()).unwrap(),
            client_id: "gateway".to_owned(),
            private_key: key,
            assertion_audience: auth.issuer(),
            gateway_resource: RESOURCE.to_owned(),
            downstream_resource: AUDIENCE.to_owned(),
            downstream_scopes: vec![SCOPE.to_owned()],
            attempt_timeout: Duration::from_secs(2),
            generation: "breg-mcp-v1".to_owned(),
        })
        .unwrap();
        let expires_at = chrono::Utc::now().timestamp() + 300;
        let caller = |subject: &str| {
            let token = auth.issue_access_token("chat-host", subject, RESOURCE, SCOPE, expires_at);
            VerifiedCaller::for_test(
                &auth.issuer(),
                subject,
                "chat-host",
                &token,
                expires_at,
                "principal",
                "client",
            )
        };
        let citizen_a = caller("citizen-a");
        let citizen_b = caller("citizen-b");

        let observed = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let client_ports = Arc::new(Mutex::new(BTreeSet::<u16>::new()));
        let observed_route = Arc::clone(&observed);
        let ports_route = Arc::clone(&client_ports);
        let app = axum::Router::new().fallback(
            move |ConnectInfo(addr): ConnectInfo<SocketAddr>,
                  headers: axum::http::HeaderMap,
                  query: axum::extract::RawQuery| {
                let observed = Arc::clone(&observed_route);
                let client_ports = Arc::clone(&ports_route);
                async move {
                    client_ports.lock().expect("ports lock").insert(addr.port());
                    let bearer = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.strip_prefix("Bearer "))
                        .expect("bearer header");
                    let payload = bearer.split('.').nth(1).expect("jwt payload");
                    let claims: serde_json::Value = serde_json::from_slice(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(payload)
                            .expect("base64"),
                    )
                    .expect("claims");
                    let sub = claims["sub"].as_str().expect("sub").to_owned();
                    let profile = query.0.unwrap_or_default();
                    observed.lock().expect("observed lock").push((profile, sub));
                    (
                        [
                            (
                                "traceparent",
                                "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                            ),
                            ("cache-control", "no-store"),
                        ],
                        axum::Json(serde_json::json!({})),
                    )
                }
            },
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap()
        });

        let factory = BRegClientFactory::new(
            origin,
            Duration::from_secs(2),
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .unwrap();

        // Concurrent calls on the same Tokio task via `tokio::join!` keep strictly
        // isolated authorizations.
        let (res_a, res_b) = tokio::join!(
            factory.scope(
                tokens.authorization(&citizen_a).unwrap(),
                None,
                |client| async move { client.registry_metadata(Some("profile-a")).await },
            ),
            factory.scope(
                tokens.authorization(&citizen_b).unwrap(),
                None,
                |client| async move { client.registry_metadata(Some("profile-b")).await },
            ),
        );
        assert!(res_a.is_ok(), "{:?}", res_a.err());
        assert!(res_b.is_ok(), "{:?}", res_b.err());

        // Sequential calls reuse pooled keep-alive TCP connections rather than
        // opening a fresh connection per call.
        for _ in 0..4 {
            let res = factory
                .scope(
                    tokens.authorization(&citizen_a).unwrap(),
                    None,
                    |client| async move { client.registry_metadata(Some("profile-a")).await },
                )
                .await;
            assert!(res.is_ok(), "{:?}", res.err());
        }

        server.abort();

        let pairs = observed.lock().expect("observed lock");
        assert_eq!(pairs.len(), 6);
        for (profile, sub) in pairs.iter() {
            if profile.contains("profile-a") {
                assert_eq!(sub, "citizen-a", "cross-caller credential mismatch");
            } else if profile.contains("profile-b") {
                assert_eq!(sub, "citizen-b", "cross-caller credential mismatch");
            } else {
                panic!("unexpected profile query: {profile}");
            }
        }
        let distinct_connections = client_ports.lock().expect("ports lock").len();
        assert!(
            distinct_connections <= 2,
            "expected pooled keep-alive reuse across 6 requests, saw {distinct_connections} distinct TCP connections"
        );
    }

    #[test]
    fn a_zero_attempt_timeout_is_refused() {
        assert!(BRegClientFactory::new(
            Url::parse("https://registry.example.test/").expect("URL"),
            Duration::ZERO,
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .is_err());
    }
}
