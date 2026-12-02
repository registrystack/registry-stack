// SPDX-License-Identifier: Apache-2.0
//! Typed payment routes sharing the Adapter's authentication and database host.

use super::{
    config::{PaymentsConfig, API_VERSION, KIND},
    g2p_config::G2pConnection,
    g2p_model::{G2pAttempt, G2pAttemptState, G2pError},
    g2p_registry::BregG2pBridge,
    g2p_service::{G2pService, HttpG2pProvider},
    g2p_store::{migrate_g2p, G2pStore},
    pack::{
        ConnectorKind, PaymentCapability, PaymentOperationMapping, PaymentProviderAuth,
        PaymentProviderPack, ProviderPackPin,
    },
    provider_mapping::{PaymentMappingProgram, PaymentMappingRegistry},
    registry::BregBridge,
    service::{PaymentFailure, PaymentService, SyntheticProvider},
    store::{migrate, PaymentStore},
};
use crate::serve::{Authenticator, Caller, CallerRefusal, ServeError};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use registry_adapter_core::AdapterRuntimeConfig;
use registry_payment_protocol::{
    CollectionAccepted, DisbursementAccepted, DisbursementState, DisbursementStatus, Money,
    PaymentProblem, PaymentProblemCode as Error, ProviderConfirmation, RecordProviderConfirmation,
    RecordReceipt, RequestCollection, RequestDisbursement,
};
use registry_platform_authcommon::{DeclaredScope, FailedCheck, RefusalNote};
use registry_platform_config::{
    RuntimeConfigLoader, RuntimeEnvelope, SecretProvider, SecretResolver,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

const MAX_PAYMENT_BODY_BYTES: usize = 4096;

struct HttpState {
    authenticator: Authenticator,
    service: PaymentService,
    g2p: G2pService,
    disbursements: Vec<G2pConnection>,
}

/// Fixed payment routes and wire schemas, without origins or credential references.
#[cfg(feature = "schema")]
pub fn contract(config: &PaymentsConfig) -> serde_json::Value {
    use registry_payment_protocol::ReadDisbursement;
    use registry_payment_protocol::{CollectionAccepted, CollectionStatus, RegistryReceipt};
    serde_json::json!({
        "protocol":"payments/v1",
        "authentication":"OIDC access tokens under the Adapter runtime issuer and client policy",
        "simulation":config.disbursements.is_empty() && config.connections.iter().all(|connection| connection.binding.simulation),
        "connections":config.connections.iter().map(|connection| {
            let base=format!("/v1/payments/{}/collections",connection.id);
            serde_json::json!({
                "connection":connection.id,
                "allowedClients":connection.allowed_clients,
                "requiredScope":connection.required_scope,
                "operations":[
                    {"operation":"payments.request-collection/v1","method":"POST","path":base,"successStatus":202,"effect":"mutation"},
                    {"operation":"payments.request-collection-receipt/v1","method":"POST","path":format!("{base}/receipt"),"successStatus":200,"effect":"read","recoveryOnly":true},
                    {"operation":"payments.read-collection/v1","method":"GET","path":format!("{base}/{{collectionId}}"),"successStatus":200,"effect":"read"},
                    {"operation":"payments.record-receipt/v1","method":"POST","path":format!("{base}/{{collectionId}}/record-receipt"),"successStatus":200,"effect":"mutation"}
                ]
            })
        }).chain(config.disbursements.iter().map(|connection| {
            let base=format!("/v1/payments/{}/disbursements",connection.id);
            serde_json::json!({
                "connection":connection.id,
                "allowedClients":connection.allowed_clients,
                "requiredScope":connection.required_scope,
                "operations":[
                    {"operation":"payments.request-disbursement/v1","method":"POST","path":base,"successStatus":202,"effect":"mutation"},
                    {"operation":"payments.request-disbursement-receipt/v1","method":"POST","path":format!("{base}/receipt"),"successStatus":200,"effect":"read","recoveryOnly":true},
                    {"operation":"payments.read-disbursement/v1","method":"GET","path":format!("{base}/{{disbursementId}}"),"successStatus":200,"effect":"read"},
                    {"operation":"payments.record-provider-confirmation/v1","method":"POST","path":format!("{base}/{{disbursementId}}/record-provider-confirmation"),"successStatus":200,"effect":"mutation"}
                ]
            })
        })).collect::<Vec<_>>(),
        "schemas":{
            "RequestCollection":schemars::schema_for!(RequestCollection),
            "CollectionAccepted":schemars::schema_for!(CollectionAccepted),
            "CollectionStatus":schemars::schema_for!(CollectionStatus),
            "RecordReceipt":schemars::schema_for!(RecordReceipt),
            "RegistryReceipt":schemars::schema_for!(RegistryReceipt),
            "RequestDisbursement":schemars::schema_for!(RequestDisbursement),
            "ReadDisbursement":schemars::schema_for!(ReadDisbursement),
            "DisbursementAccepted":schemars::schema_for!(DisbursementAccepted),
            "DisbursementStatus":schemars::schema_for!(DisbursementStatus),
            "RecordProviderConfirmation":schemars::schema_for!(RecordProviderConfirmation),
            "ProviderConfirmation":schemars::schema_for!(ProviderConfirmation),
            "PaymentProblem":registry_payment_protocol::payment_problem_schema()
        }
    })
}

/// Read the payment file for the combined startup decision.
pub(crate) fn load_config(
    path: &Path,
    declared: registry_platform_config::DeclaredPosture,
) -> registry_platform_config::RuntimeFileCheck<PaymentsConfig> {
    RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: API_VERSION,
            kind: KIND,
        },
        declared,
    )
    .require_trusted_ownership()
    .check_offline(path, true, |_| "")
}

fn validate_payments(
    loaded: &registry_platform_config::LoadedRuntimeConfig<PaymentsConfig>,
) -> Result<(), ServeError> {
    loaded
        .config
        .validate(loaded.development.as_ref())
        .map_err(|error| {
            ServeError::Configuration(format!(
                "{}: payment connections were refused",
                error.code()
            ))
        })?;
    Ok(())
}

fn resolver(
    runtime: &AdapterRuntimeConfig,
    witness: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<SecretResolver, ServeError> {
    match &runtime.secret_providers {
        Some(providers) => providers.resolver(witness),
        None => SecretResolver::new([SecretProvider::Environment], ""),
    }
    .map_err(|_| refused("payment secret providers were refused"))
}

fn mapping_auth_matches(
    operation: Option<&PaymentOperationMapping>,
    expected: PaymentProviderAuth,
) -> bool {
    operation.is_some_and(|operation| operation.auth == expected)
}

fn live_disbursement_auth_supported(auth: PaymentProviderAuth) -> bool {
    matches!(
        auth,
        PaymentProviderAuth::Bearer | PaymentProviderAuth::MifosLegacySignature
    )
}

const MAX_PAYMENT_PROVIDER_PACKS: usize = 32;

struct LoadedPaymentPacks {
    by_digest: BTreeMap<String, (PaymentProviderPack, Vec<u8>)>,
    mapping: Option<Arc<PaymentMappingRegistry>>,
}

impl LoadedPaymentPacks {
    fn for_pin(&self, pin: &ProviderPackPin) -> Result<&PaymentProviderPack, ServeError> {
        let (pack, bytes) = self
            .by_digest
            .get(&pin.digest)
            .ok_or_else(|| refused("pinned payment provider pack was not supplied"))?;
        pack.check_pin(pin, bytes)
            .map_err(|_| refused("payment provider pack pin differs"))?;
        Ok(pack)
    }
}

fn load_provider_packs(paths: &[PathBuf]) -> Result<LoadedPaymentPacks, ServeError> {
    if paths.len() > MAX_PAYMENT_PROVIDER_PACKS {
        return Err(refused("too many payment provider packs were supplied"));
    }
    let mut by_digest = BTreeMap::new();
    let mut mapping = PaymentMappingRegistry::new();
    let mut mapped_count = 0;
    for path in paths {
        let absolute = std::fs::canonicalize(path)
            .map_err(|_| refused("payment provider pack could not be read"))?;
        let bytes = std::fs::read(&absolute)
            .map_err(|_| refused("payment provider pack could not be read"))?;
        let pack = PaymentProviderPack::from_yaml(&bytes)
            .map_err(|_| refused("payment provider pack was refused"))?;
        pack.validate()
            .map_err(|_| refused("payment provider pack was refused"))?;
        let digest = registry_platform_config::sha256_uri(&bytes);
        if by_digest.contains_key(&digest) {
            return Err(refused("payment provider pack was supplied more than once"));
        }
        if pack.connector == ConnectorKind::AdapterPaymentHttpV1 {
            let root = absolute
                .parent()
                .ok_or_else(|| refused("payment provider pack path was refused"))?;
            let scripts = pack
                .mapping
                .as_ref()
                .ok_or_else(|| refused("payment provider pack mapping was refused"))?
                .scripts
                .iter()
                .map(|script| {
                    let script_path =
                        std::fs::canonicalize(root.join(&script.path)).map_err(|_| {
                            refused("payment provider mapping artifact could not be read")
                        })?;
                    if !script_path.starts_with(root) || !script_path.is_file() {
                        return Err(refused("payment provider mapping artifact was refused"));
                    }
                    let bytes = std::fs::read(script_path).map_err(|_| {
                        refused("payment provider mapping artifact could not be read")
                    })?;
                    Ok((script.path.clone(), bytes))
                })
                .collect::<Result<BTreeMap<_, _>, ServeError>>()?;
            let program = PaymentMappingProgram::compile(&pack, &bytes, &scripts)
                .map_err(|_| refused("payment provider mapping was refused"))?;
            mapping
                .insert(program)
                .map_err(|_| refused("payment provider mapping registry was refused"))?;
            mapped_count += 1;
        }
        by_digest.insert(digest, (pack, bytes));
    }
    Ok(LoadedPaymentPacks {
        by_digest,
        mapping: (mapped_count > 0).then(|| Arc::new(mapping)),
    })
}

/// A payment configuration whose packs, mapping and credentials are settled,
/// before any database work: the caller migrates and grants, then builds the
/// router over the runtime pool.
pub(crate) struct PreparedPayments {
    config: PaymentsConfig,
    packs: LoadedPaymentPacks,
    resolver: Arc<SecretResolver>,
    authenticator: Authenticator,
    g2p_provider: HttpG2pProvider,
    peer_policy: registry_platform_httputil::PeerPolicy,
    posture: registry_platform_config::Posture,
    development: Option<registry_platform_config::DevelopmentWitness>,
    deployment: String,
}

pub(super) fn payment_peer_policy(
    posture: registry_platform_config::Posture,
) -> registry_platform_httputil::PeerPolicy {
    use registry_platform_config::Posture;
    use registry_platform_httputil::PeerPolicy;
    match posture {
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
    }
}

impl PreparedPayments {
    pub(crate) async fn prepare(
        runtime: &AdapterRuntimeConfig,
        loaded: registry_platform_config::LoadedRuntimeConfig<PaymentsConfig>,
        provider_pack_paths: &[PathBuf],
    ) -> Result<Self, ServeError> {
        let posture = loaded.posture.posture();
        let peer_policy = payment_peer_policy(posture);
        validate_payments(&loaded)?;
        let config = loaded.config;
        let development = loaded.development;
        let packs = load_provider_packs(provider_pack_paths)?;
        for connection in &config.connections {
            let Some(pin) = connection.binding.provider_pack.as_ref() else {
                if connection.binding.simulation {
                    continue;
                }
                return Err(refused("payment connection must pin the provider pack"));
            };
            let pack = packs.for_pin(pin)?;
            if pack.connector
                != connection
                    .binding
                    .connector_kind(development.as_ref())
                    .map_err(|_| refused("the payment provider was refused"))?
                || !pack.capabilities.contains(&PaymentCapability::Collection)
            {
                return Err(refused(
                    "payment provider pack lacks collection capability or connector",
                ));
            }
            if matches!(
                connection
                    .binding
                    .provider(development.as_ref())
                    .map_err(|_| refused("the payment provider was refused"))?,
                super::config::CollectionProvider::Http { .. }
            ) && !mapping_auth_matches(
                pack.mapping
                    .as_ref()
                    .and_then(|mapping| mapping.collection.as_ref()),
                PaymentProviderAuth::Bearer,
            ) {
                return Err(refused(
                    "payment provider collection mapping requires unsupported authentication",
                ));
            }
        }
        for connection in &config.disbursements {
            let pack = packs.for_pin(&connection.binding.provider_pack)?;
            if pack.connector != ConnectorKind::AdapterPaymentHttpV1
                || !pack.capabilities.contains(&PaymentCapability::Disbursement)
            {
                return Err(refused(
                    "payment provider pack lacks generic HTTP disbursement capability",
                ));
            }
            if !mapping_auth_matches(
                pack.mapping
                    .as_ref()
                    .and_then(|mapping| mapping.disbursement.as_ref()),
                connection.binding.provider.auth_profile(),
            ) {
                return Err(refused(
                "payment provider disbursement mapping authentication differs from the connection",
            ));
            }
            if !live_disbursement_auth_supported(connection.binding.provider.auth_profile()) {
                return Err(refused(
                "payment provider disbursement authentication is not implemented by the live host",
            ));
            }
        }
        let resolver = Arc::new(resolver(runtime, development.as_ref())?);
        for connection in &config.connections {
            for reference in [
                &connection.binding.provider_credential_ref,
                &connection.binding.registry.credential_ref,
            ] {
                let value = resolver
                    .resolve(reference.as_str())
                    .map_err(|_| refused("a payment credential could not be resolved"))?;
                let value = std::str::from_utf8(value.expose_secret())
                    .map_err(|_| refused("a payment credential was refused"))?;
                registry_platform_httputil::client::BearerToken::new(value.to_owned())
                    .map_err(|_| refused("a payment credential was refused"))?;
            }
        }
        for connection in &config.disbursements {
            let references = [
                connection.binding.provider.credential_ref(),
                &connection.binding.registry.credential_ref,
            ];
            for reference in references {
                let value = resolver
                    .resolve(reference.as_str())
                    .map_err(|_| refused("a payment credential could not be resolved"))?;
                let value = std::str::from_utf8(value.expose_secret())
                    .map_err(|_| refused("a payment credential was refused"))?;
                registry_platform_httputil::client::BearerToken::new(value.to_owned())
                    .map_err(|_| refused("a payment credential was refused"))?;
            }
        }
        let authenticator = crate::serve::authenticator(runtime, &resolver)
            .await?
            .with_peer_policy(peer_policy);
        // Transit signer and verifier setup reads no database, so a wrong
        // socket, mount or key refuses here, before any grant.
        let g2p_provider_bindings = config
            .disbursements
            .iter()
            .map(|connection| connection.binding.provider.clone())
            .collect::<Vec<_>>();
        let g2p_provider = HttpG2pProvider::initialize(resolver.clone(), &g2p_provider_bindings)
            .await
            .map_err(|_| refused("payment disbursement authentication initialization failed"))?;
        Ok(Self {
            config,
            packs,
            resolver,
            authenticator,
            g2p_provider: g2p_provider.with_peer_policy(peer_policy),
            peer_policy,
            posture,
            development,
            deployment: runtime.id.as_str().to_owned(),
        })
    }

    /// Create the collection and G2P tables as the migration role.
    pub(crate) async fn migrate(client: &mut deadpool_postgres::Client) -> Result<(), ServeError> {
        migrate(client)
            .await
            .map_err(|_| refused("payment database migration failed"))?;
        migrate_g2p(client)
            .await
            .map_err(|_| refused("G2P database migration failed"))
    }

    /// What the runtime role must hold: the collection tables, and the G2P
    /// tables when a disbursement connection is declared.
    pub(crate) fn requirements(&self) -> crate::serve::Requirements {
        crate::serve::Requirements::payments(!self.config.disbursements.is_empty())
    }

    pub(crate) async fn into_router(
        self,
        pool: deadpool_postgres::Pool,
    ) -> Result<Router, ServeError> {
        let Self {
            config,
            packs,
            resolver,
            authenticator,
            g2p_provider,
            peer_policy,
            posture,
            development,
            deployment,
        } = self;
        let store = PaymentStore::new(pool.clone(), deployment.clone(), posture)
            .with_development(development);
        store.check_privileges().await.map_err(|_| {
            refused("payment runtime role lacks required table or sequence privileges")
        })?;
        let g2p_store = G2pStore::new(pool.clone(), deployment.clone(), posture);
        if !config.disbursements.is_empty() {
            g2p_store.check_privileges().await.map_err(|_| {
                refused("G2P runtime role lacks required table or sequence privileges")
            })?;
        }
        let g2p = G2pService::new(
            g2p_store,
            Arc::new(BregG2pBridge::new(resolver.clone(), peer_policy)),
            Arc::new(g2p_provider),
        );
        let g2p = if let Some(mapping) = packs.mapping.clone() {
            g2p.with_mapping(mapping)
        } else {
            g2p
        };
        let disbursements = config.disbursements.clone();
        let service = PaymentService::new(
            config,
            store,
            Arc::new(BregBridge::new(resolver.clone(), peer_policy)),
            Arc::new(
                // The development-only simulator is the only admitted collection
                // provider. Its connector applies no peer posture policy. A
                // mapped collection provider uses the same policy as disbursement.
                SyntheticProvider::new(resolver, packs.mapping)
                    .with_peer_policy(peer_policy)
                    .with_development(development),
            ),
        )
        .map_err(|_| refused("payment service was refused"))?;
        let state = Arc::new(HttpState {
            authenticator,
            service,
            g2p,
            disbursements,
        });
        Ok(payment_router(state))
    }
}

/// The payment routes over `state`, with the refusal recording layer.
fn payment_router(state: Arc<HttpState>) -> Router {
    Router::new()
        .route("/v1/payments/{connection}/collections", post(request))
        .route(
            "/v1/payments/{connection}/collections/receipt",
            post(request_receipt),
        )
        .route(
            "/v1/payments/{connection}/collections/{collection}",
            get(read),
        )
        .route(
            "/v1/payments/{connection}/collections/{collection}/record-receipt",
            post(record_receipt),
        )
        .route(
            "/v1/payments/{connection}/disbursements",
            post(request_disbursement),
        )
        .route(
            "/v1/payments/{connection}/disbursements/receipt",
            post(disbursement_receipt),
        )
        .route(
            "/v1/payments/{connection}/disbursements/{disbursement}",
            get(read_disbursement),
        )
        .route(
            "/v1/payments/{connection}/disbursements/{disbursement}/record-provider-confirmation",
            post(record_provider_confirmation),
        )
        .layer(DefaultBodyLimit::max(MAX_PAYMENT_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            crate::metrics::refusal_recorder(),
            crate::metrics::record_refusals,
        ))
        .with_state(state)
}

pub async fn run_only(
    runtime_path: &Path,
    payments_path: &Path,
    provider_pack_paths: &[PathBuf],
    declared: registry_platform_config::DeclaredPosture,
) -> Result<(), ServeError> {
    let (loaded, payments, posture) =
        crate::serve::load_serve_configuration(runtime_path, Some(payments_path), declared)?;
    let runtime = loaded.config;
    crate::serve::check_database(&runtime.database)?;
    let resolver = resolver(&runtime, loaded.development.as_ref())?;
    let prepared = PreparedPayments::prepare(
        &runtime,
        payments.ok_or_else(|| refused("the payment configuration could not be loaded"))?,
        provider_pack_paths,
    )
    .await?;
    let pool = crate::serve::pool(
        &runtime.database,
        &resolver,
        false,
        loaded.development.as_ref(),
    )?;
    let requirements = Arc::new(prepared.requirements());
    {
        let migration = crate::serve::pool(
            &runtime.database,
            &resolver,
            true,
            loaded.development.as_ref(),
        )?;
        let mut client = migration
            .get()
            .await
            .map_err(|_| refused("payment migration database unavailable"))?;
        PreparedPayments::migrate(&mut client).await?;
        // When the grant step makes no grant, the privilege check in
        // `into_router` refuses a role that lacks one.
        crate::serve::grant_when_split(&mut client, &pool, &requirements).await?;
    }
    let (stopping, stopped) = tokio::sync::watch::channel(false);
    let posture = Arc::new(posture);
    let probe_pool = pool.clone();
    let probes = crate::facade::probe_routes(get(move || {
        let pool = probe_pool.clone();
        let requirements = Arc::clone(&requirements);
        let posture = Arc::clone(&posture);
        let stopped = stopped.clone();
        async move {
            crate::facade::readiness_response(&posture, &stopped, &pool, false, &requirements).await
        }
    }));
    let router = prepared
        .into_router(pool)
        .await?
        .merge(probes)
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(declared.posture))
        .layer(registry_platform_httpsec::posture_mark(declared.posture));
    let shutdown = crate::serve::shutdown_signal()?;
    let listener = tokio::net::TcpListener::bind(runtime.listener.bind.0)
        .await
        .map_err(|_| refused("payment listener could not bind"))?;
    let local = listener
        .local_addr()
        .map_err(|_| refused("payment listener address is unavailable"))?;
    tracing::info!(address = %local, "payment listener ready");
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.await;
            stopping.send_replace(true);
        })
        .await
        .map_err(|_| refused("payment listener stopped"))
}

async fn caller(state: &HttpState, headers: &HeaderMap) -> Result<Caller, HttpError> {
    let mut values = headers.get_all("authorization").iter();
    let value = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        (None, _) => {
            return Err(HttpError::refused(
                Error::Unauthenticated,
                FailedCheck::CredentialMissing,
            ))
        }
        _ => None,
    }
    .ok_or(HttpError::refused(
        Error::Unauthenticated,
        FailedCheck::CredentialMalformed,
    ))?;
    let bearer = registry_platform_authcommon::parse_bearer_token(value)
        .map_err(|error| HttpError::refused(Error::Unauthenticated, error.failed_check()))?;
    state
        .authenticator
        .authenticate(bearer)
        .await
        .map_err(caller_refusal_error)
}

/// Map any failed check to its payment HTTP refusal code through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
const fn payment_refusal_error(check: FailedCheck) -> Error {
    use registry_platform_authcommon::RefusalClass;
    match check.class() {
        RefusalClass::Credential => Error::Unauthenticated,
        RefusalClass::Admission => Error::Forbidden,
        RefusalClass::Unavailable => Error::Unavailable,
    }
}

#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn caller_refusal_error(error: CallerRefusal) -> HttpError {
    let code = match error {
        CallerRefusal::DevelopmentAssertion => Error::Unauthenticated,
        CallerRefusal::Unauthenticated(note) => payment_refusal_error(note.check),
        CallerRefusal::Unavailable => payment_refusal_error(FailedCheck::KeySourceUnavailable),
    };
    HttpError {
        code,
        check: Some(error.note()),
        declared: None,
    }
}

#[cfg(test)]
pub(crate) fn corpus_refusal(refusal: CallerRefusal) -> Response {
    caller_refusal_error(refusal).into_response()
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, HttpError> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value
            .to_str()
            .map_err(|_| HttpError::plain(Error::InvalidRequest)),
        _ => Err(HttpError::plain(Error::InvalidRequest)),
    }
}
fn body<T: DeserializeOwned>(headers: &HeaderMap, uri: &Uri, bytes: &[u8]) -> Result<T, HttpError> {
    if bytes.len() > MAX_PAYMENT_BODY_BYTES
        || uri.query().is_some()
        || single_header(headers, "content-type")? != "application/json"
    {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    // The payment wire contract requires named fields in a JSON object.
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let request =
        T::deserialize(&mut decoder).map_err(|_| HttpError::plain(Error::InvalidRequest))?;
    decoder
        .end()
        .map_err(|_| HttpError::plain(Error::InvalidRequest))?;
    Ok(request)
}
fn collection(value: &str) -> Result<Uuid, HttpError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or(HttpError::plain(Error::InvalidRequest))
}

async fn request(
    State(state): State<Arc<HttpState>>,
    RoutePath(connection): RoutePath<String>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let request: RequestCollection = body(&headers, &uri, &bytes)?;
    let key = single_header(&headers, "idempotency-key")?;
    let result = state
        .service
        .request(&connection, &caller, key, &request)
        .await;
    finish(
        &state,
        &caller,
        "request",
        audited_attempt(&result),
        true,
        StatusCode::ACCEPTED,
        result,
    )
    .await
}
async fn request_receipt(
    State(state): State<Arc<HttpState>>,
    RoutePath(connection): RoutePath<String>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let request: RequestCollection = body(&headers, &uri, &bytes)?;
    let key = single_header(&headers, "idempotency-key")?;
    let result = state
        .service
        .request_receipt(&connection, &caller, key, &request)
        .await;
    finish(
        &state,
        &caller,
        "request-receipt",
        audited_attempt(&result),
        false,
        StatusCode::OK,
        result,
    )
    .await
}
async fn read(
    State(state): State<Arc<HttpState>>,
    RoutePath((connection, id)): RoutePath<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    if uri.query().is_some() || !bytes.is_empty() {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    let id = collection(&id)?;
    let result = state.service.read(&connection, &caller, id).await;
    finish(
        &state,
        &caller,
        "read",
        Some(id),
        false,
        StatusCode::OK,
        result,
    )
    .await
}
async fn record_receipt(
    State(state): State<Arc<HttpState>>,
    RoutePath((connection, id)): RoutePath<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let id = collection(&id)?;
    let request: RecordReceipt = body(&headers, &uri, &bytes)?;
    if request.collection_id != id {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    let key = single_header(&headers, "idempotency-key")?;
    let result = state
        .service
        .record_receipt(&connection, &caller, key, id)
        .await;
    finish(
        &state,
        &caller,
        "record-receipt",
        Some(id),
        true,
        StatusCode::OK,
        result,
    )
    .await
}

async fn g2p_connection<'a>(
    state: &'a HttpState,
    id: &str,
    caller: &Caller,
    operation: &str,
) -> Result<&'a G2pConnection, HttpError> {
    let selected = state
        .disbursements
        .iter()
        .find(|entry| entry.id == id)
        .ok_or(PaymentFailure::concealing(Error::NotFound))
        .and_then(|connection| {
            if !connection.allowed_clients.contains(&caller.client_id) {
                Err(PaymentFailure::refused(
                    Error::Forbidden,
                    FailedCheck::RequesterClient,
                ))
            } else if !caller.scopes.contains(&connection.required_scope) {
                Err(PaymentFailure::scope_refused(
                    &connection.id,
                    &connection.required_scope,
                    &caller.scope_claim,
                ))
            } else {
                Ok(connection)
            }
        });
    if let Err(failure) = &selected {
        state
            .service
            .audit_access(caller, operation, None, Some(failure.code))
            .await
            .map_err(|_| HttpError::plain(Error::Unavailable))?;
    }
    selected.map_err(HttpError::from)
}

fn g2p_principal(caller: &Caller) -> Result<String, Error> {
    super::model::digest(&[&caller.issuer, &caller.client_id, &caller.reference])
}

fn g2p_error(error: G2pError) -> PaymentFailure {
    PaymentFailure::concealing(match error {
        G2pError::InvalidRequest => Error::InvalidRequest,
        G2pError::Conflict => Error::Conflict,
        G2pError::NotFound => Error::NotFound,
        G2pError::Unavailable => Error::Unavailable,
        G2pError::OutcomeUnknown => Error::OutcomeUnknown,
        G2pError::RecoveryHeld => Error::RecoveryHeld,
    })
}

fn disbursement_accepted(attempt: &G2pAttempt) -> Result<DisbursementAccepted, Error> {
    if attempt.provider_acceptance.is_none() {
        return Err(Error::OutcomeUnknown);
    }
    let accepted = DisbursementAccepted {
        disbursement_id: attempt.id,
        instruction_record_id: attempt.instruction.record_id,
        instruction_id: attempt.instruction.instruction_id,
        instruction_version: attempt.instruction.instruction_version,
        binding_revision: attempt.binding_revision.clone(),
        simulation: false,
    };
    accepted.validate().map_err(|_| Error::Unavailable)?;
    Ok(accepted)
}

fn disbursement_status(attempt: &G2pAttempt) -> Result<DisbursementStatus, Error> {
    let state = match attempt.state {
        G2pAttemptState::ProviderAccepted => DisbursementState::Accepted,
        G2pAttemptState::ProviderPending => DisbursementState::Pending,
        G2pAttemptState::ProviderConfirmed
        | G2pAttemptState::ConfirmationPrepared
        | G2pAttemptState::ConfirmationRecorded => DisbursementState::ProviderConfirmed,
        G2pAttemptState::ProviderFailed => DisbursementState::Failed,
        G2pAttemptState::BindPrepared
        | G2pAttemptState::Bound
        | G2pAttemptState::DispatchStarted
        | G2pAttemptState::ProviderUnknown => DisbursementState::Unknown,
    };
    let value = DisbursementStatus {
        disbursement_id: attempt.id,
        instruction_record_id: attempt.instruction.record_id,
        instruction_id: attempt.instruction.instruction_id,
        instruction_version: attempt.instruction.instruction_version,
        binding_revision: attempt.binding_revision.clone(),
        simulation: false,
        state,
        money: Money {
            value: attempt.instruction.amount(),
            currency: attempt.instruction.currency.clone(),
            scale: attempt.instruction.currency_scale,
        },
        provider_reference: if state == DisbursementState::ProviderConfirmed {
            attempt
                .provider_observation
                .as_ref()
                .and_then(|observation| observation.provider_reference.clone())
        } else {
            None
        },
        failure_reason: (state == DisbursementState::Failed)
            .then(|| "provider-reported-failure".to_owned()),
    };
    value.validate().map_err(|_| Error::Unavailable)?;
    Ok(value)
}

async fn request_disbursement(
    State(state): State<Arc<HttpState>>,
    RoutePath(connection): RoutePath<String>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let request: RequestDisbursement = body(&headers, &uri, &bytes)?;
    request
        .validate()
        .map_err(|_| HttpError::plain(Error::InvalidRequest))?;
    let key = single_header(&headers, "idempotency-key")?;
    if !super::config::text(key, 128) {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    let selected = g2p_connection(&state, &connection, &caller, "request-disbursement").await?;
    let result = state
        .g2p
        .request_disbursement(
            &connection,
            &g2p_principal(&caller).map_err(HttpError::plain)?,
            key,
            request.instruction_record_id,
            request.instruction_version,
            selected.binding.clone(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )
        .await
        .map_err(g2p_error)
        .and_then(|attempt| disbursement_accepted(&attempt).map_err(PaymentFailure::from));
    finish(
        &state,
        &caller,
        "request-disbursement",
        audited_attempt(&result),
        true,
        StatusCode::ACCEPTED,
        result,
    )
    .await
}

async fn disbursement_receipt(
    State(state): State<Arc<HttpState>>,
    RoutePath(connection): RoutePath<String>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let request: RequestDisbursement = body(&headers, &uri, &bytes)?;
    request
        .validate()
        .map_err(|_| HttpError::plain(Error::InvalidRequest))?;
    let key = single_header(&headers, "idempotency-key")?;
    if !super::config::text(key, 128) {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    g2p_connection(&state, &connection, &caller, "request-disbursement-receipt").await?;
    let result = state
        .g2p
        .request_receipt(
            &connection,
            &g2p_principal(&caller).map_err(HttpError::plain)?,
            key,
            request.instruction_record_id,
            request.instruction_version,
        )
        .await
        .map_err(g2p_error)
        .and_then(|attempt| disbursement_accepted(&attempt).map_err(PaymentFailure::from));
    finish(
        &state,
        &caller,
        "request-disbursement-receipt",
        audited_attempt(&result),
        false,
        StatusCode::OK,
        result,
    )
    .await
}

async fn read_disbursement(
    State(state): State<Arc<HttpState>>,
    RoutePath((connection, id)): RoutePath<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    if uri.query().is_some() || !bytes.is_empty() {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    g2p_connection(&state, &connection, &caller, "read-disbursement").await?;
    let id = collection(&id)?;
    let result = state
        .g2p
        .disbursement_status(
            &connection,
            &g2p_principal(&caller).map_err(HttpError::plain)?,
            id,
        )
        .await
        .map_err(g2p_error)
        .and_then(|attempt| disbursement_status(&attempt).map_err(PaymentFailure::from));
    finish(
        &state,
        &caller,
        "read-disbursement",
        Some(id),
        false,
        StatusCode::OK,
        result,
    )
    .await
}

async fn record_provider_confirmation(
    State(state): State<Arc<HttpState>>,
    RoutePath((connection, id)): RoutePath<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, HttpError> {
    let caller = caller(&state, &headers).await?;
    let id = collection(&id)?;
    let request: RecordProviderConfirmation = body(&headers, &uri, &bytes)?;
    if request.disbursement_id != id {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    let key = single_header(&headers, "idempotency-key")?;
    if !super::config::text(key, 128) {
        return Err(HttpError::plain(Error::InvalidRequest));
    }
    g2p_connection(&state, &connection, &caller, "record-provider-confirmation").await?;
    let result = state
        .g2p
        .record_provider_confirmation(
            &connection,
            &g2p_principal(&caller).map_err(HttpError::plain)?,
            key,
            id,
        )
        .await
        .map_err(g2p_error)
        .and_then(|attempt| -> Result<_, PaymentFailure> {
            if attempt.state != G2pAttemptState::ConfirmationRecorded {
                return Err(Error::RecoveryHeld.into());
            }
            let status = disbursement_status(&attempt)?;
            let confirmation = ProviderConfirmation {
                disbursement_id: id,
                instruction_record_id: attempt.instruction.record_id,
                instruction_id: attempt.instruction.instruction_id,
                instruction_version: attempt.instruction.instruction_version,
                binding_revision: attempt.binding_revision,
                simulation: false,
                money: status.money,
                provider_reference: status.provider_reference.ok_or(Error::Unavailable)?,
                provider_result_digest: attempt.provider_result_digest.ok_or(Error::Unavailable)?,
            };
            confirmation.validate().map_err(|_| Error::Unavailable)?;
            Ok(confirmation)
        });
    finish(
        &state,
        &caller,
        "record-provider-confirmation",
        Some(id),
        true,
        StatusCode::OK,
        result,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish<T: Serialize>(
    state: &HttpState,
    caller: &Caller,
    operation: &str,
    id: Option<Uuid>,
    mutation: bool,
    status: StatusCode,
    result: Result<T, PaymentFailure>,
) -> Result<Response, HttpError> {
    state
        .service
        .audit_access(
            caller,
            operation,
            id,
            result.as_ref().err().map(|failure| failure.code),
        )
        .await
        .map_err(|_| {
            HttpError::plain(if mutation {
                Error::OutcomeUnknown
            } else {
                Error::Unavailable
            })
        })?;
    result
        .map(|value| headers((status, Json(value)).into_response()))
        .map_err(HttpError::from)
}

/// The attempt an accepted request names, recorded in its audit event.
trait AuditedAttempt {
    fn attempt_id(&self) -> Uuid;
}
impl AuditedAttempt for CollectionAccepted {
    fn attempt_id(&self) -> Uuid {
        self.collection_id
    }
}
impl AuditedAttempt for DisbursementAccepted {
    fn attempt_id(&self) -> Uuid {
        self.disbursement_id
    }
}
fn audited_attempt<T: AuditedAttempt, E>(result: &Result<T, E>) -> Option<Uuid> {
    result.as_ref().ok().map(AuditedAttempt::attempt_id)
}

/// A payment error with, for a refused caller, the check it failed.
struct HttpError {
    code: Error,
    check: Option<RefusalNote>,
    declared: Option<DeclaredScope>,
}
impl HttpError {
    fn plain(code: Error) -> Self {
        Self {
            code,
            check: None,
            declared: None,
        }
    }
    fn refused(code: Error, check: FailedCheck) -> Self {
        Self {
            code,
            check: Some(RefusalNote::new(check)),
            declared: None,
        }
    }
}
impl From<PaymentFailure> for HttpError {
    fn from(failure: PaymentFailure) -> Self {
        Self {
            code: failure.code,
            check: failure.check.map(RefusalNote::new),
            declared: failure.declared,
        }
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let problem = PaymentProblem::from(self.code);
        let status =
            StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        crate::facade::require_refusal_check(status, self.check.map(|note| note.check));
        let mut response = (status, Json(problem)).into_response();
        response.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/problem+json"),
        );
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                registry_platform_httpsec::bearer_challenge(),
            );
        }
        if let Some(note) = self.check {
            response.extensions_mut().insert(note);
        }
        if let Some(declared) = self.declared {
            response.extensions_mut().insert(declared);
        }
        headers(response)
    }
}
fn headers(mut response: Response) -> Response {
    let trace = format!(
        "00-{}-{}-00",
        Uuid::new_v4().simple(),
        &Uuid::new_v4().simple().to_string()[..16]
    );
    response.headers_mut().insert(
        "traceparent",
        HeaderValue::from_str(&trace).expect("UUID hex produces a valid trace header"),
    );
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}
fn refused(message: &str) -> ServeError {
    ServeError::Configuration(format!("adapter.payment.configuration: {message}"))
}

#[cfg(all(test, feature = "postgres-test"))]
mod refusal_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_401_carries_a_bearer_challenge() {
        let response = HttpError::refused(Error::Unauthenticated, FailedCheck::CredentialMissing)
            .into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(axum::http::header::WWW_AUTHENTICATE),
            Some(&registry_platform_httpsec::bearer_challenge())
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a refusal was built without its failed check")]
    fn a_forbidden_payment_answer_without_its_check_is_not_built() {
        let _ = HttpError::plain(Error::Forbidden).into_response();
    }

    #[test]
    fn a_payment_scope_refusal_carries_the_connection_and_its_declared_scope() {
        let response = HttpError::from(PaymentFailure::scope_refused(
            "mifos-main",
            "payments.write",
            "scp",
        ))
        .into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let declared = response
            .extensions()
            .get::<DeclaredScope>()
            .expect("the declared scope values");
        assert_eq!(declared.scope_claim(), "scp");
        assert_eq!(declared.required_scope(), Some("payments.write"));
        assert_eq!(declared.access_profile(), Some("mifos-main"));
    }

    #[test]
    fn a_forbidden_payment_answer_carries_its_check() {
        let response = HttpError::refused(Error::Forbidden, FailedCheck::Scope).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.extensions().get::<RefusalNote>().is_some());
    }

    #[tokio::test]
    async fn admission_refusals_answer_403_while_anonymous_keeps_401() {
        let (auth, staff, _) =
            crate::serve::tests::issuer_fixture(serde_json::json!({}), false).await;

        let identity_only = crate::serve::tests::issuer_token(
            &staff,
            "at+jwt",
            crate::serve::tests::STAFF_ISSUER,
            serde_json::json!({"scope": "openid profile"}),
        );
        let refusal = auth.authenticate(&identity_only).await.err().unwrap();
        let response = caller_refusal_error(refusal).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());

        let unlisted = crate::serve::tests::issuer_token(
            &staff,
            "at+jwt",
            crate::serve::tests::STAFF_ISSUER,
            serde_json::json!({"client_id": "unlisted-client"}),
        );
        let refusal = auth.authenticate(&unlisted).await.err().unwrap();
        let response = caller_refusal_error(refusal).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());

        let (declared_auth, staff2, _) =
            crate::serve::tests::issuer_fixture(serde_json::json!({"actorKind": "service"}), false)
                .await;
        let conflict = crate::serve::tests::issuer_token(
            &staff2,
            "at+jwt",
            crate::serve::tests::STAFF_ISSUER,
            serde_json::json!({"registry_actor_kind": "human"}),
        );
        let refusal = declared_auth.authenticate(&conflict).await.err().unwrap();
        let response = caller_refusal_error(refusal).into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());

        let anonymous = caller_refusal_error(CallerRefusal::unauthenticated(
            FailedCheck::CredentialMissing,
        ))
        .into_response();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            anonymous
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE),
            Some(&registry_platform_httpsec::bearer_challenge())
        );
    }

    #[test]
    fn config_refused_key_sources_answer_503() {
        let refused = caller_refusal_error(CallerRefusal::unauthenticated(
            FailedCheck::KeySourceUnavailable,
        ))
        .into_response();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(refused
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none());
    }

    #[test]
    fn every_failed_check_maps_through_refusal_class() {
        use registry_platform_authcommon::RefusalClass;
        for check in FailedCheck::ALL {
            let code = payment_refusal_error(check);
            let expected = match check.class() {
                RefusalClass::Credential => Error::Unauthenticated,
                RefusalClass::Admission => Error::Forbidden,
                RefusalClass::Unavailable => Error::Unavailable,
            };
            assert_eq!(code, expected, "{check:?}");
        }
    }

    #[tokio::test]
    async fn payment_bearer_parsing_accepts_case_insensitive_scheme_and_rejects_malformed_shapes() {
        let (auth, staff, _) =
            crate::serve::tests::issuer_fixture(serde_json::json!({}), false).await;
        let manager = deadpool_postgres::Manager::new(
            "postgresql://127.0.0.1:1/unused".parse().unwrap(),
            tokio_postgres::NoTls,
        );
        let pool = deadpool_postgres::Pool::builder(manager)
            .max_size(1)
            .build()
            .unwrap();
        let resolver =
            Arc::new(SecretResolver::new([SecretProvider::Environment], "").expect("env resolver"));
        let scratch = tempfile::tempdir().expect("scratch directory");
        let payments_file = scratch.path().join("payments.yaml");
        let payments_yaml = format!(
            "apiVersion: {API_VERSION}\nkind: {KIND}\nconnections:\n  - id: fees\n    institutionId: ministry\n    serviceId: permit\n    allowedClients: [coordinator]\n    requiredScope: payments:collections\n    binding:\n      simulation: true\n      currency: USD\n      currencyScale: 2\n      providerCredentialRef: secret:env/SIMULATOR_TOKEN\n      providerCredentialIdentity: producer\n      replayWindowSeconds: 3600\n      provider:\n        type: simulator\n        connection:\n          baseUrl: http://127.0.0.1:8099/\n          tenant: pilot\n          biller: ministry\n          billerName: Ministry\n          callbackUrl: https://programme.example.test/callback\n          payerFiBic: SIMBANK\n      registry:\n        baseUrl: http://127.0.0.1:8080/\n        recordType: service-fee-bill\n        recordRoute: service-fee-bills\n        readProfile: reporter\n        bindProfile: binder\n        receiptProfile: reporter\n        bindAction: bind-payment-attempt\n        receiptAction: record-payment-receipt\n        credentialRef: secret:env/REPORTER_TOKEN\n        credentialIdentity: payment-adapter\n"
        );
        std::fs::write(&payments_file, payments_yaml).expect("write payments yaml");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&payments_file, std::fs::Permissions::from_mode(0o600))
                .expect("mode 0600");
        }
        let loaded = load_config(
            &payments_file,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .loaded
        .expect("development payments config loads");
        let store = PaymentStore::new(
            pool.clone(),
            "payment-unit-test".to_owned(),
            registry_platform_config::Posture::Production,
        )
        .with_development(loaded.development);
        let g2p_store = G2pStore::new(
            pool,
            "payment-unit-test".to_owned(),
            registry_platform_config::Posture::Production,
        );
        let g2p_provider = HttpG2pProvider::initialize(resolver.clone(), &[])
            .await
            .expect("empty g2p provider");
        let peer_policy = registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer;
        let state = HttpState {
            authenticator: auth,
            service: PaymentService::new(
                loaded.config,
                store,
                Arc::new(BregBridge::new(resolver.clone(), peer_policy)),
                Arc::new(SyntheticProvider::new(resolver.clone(), None)),
            )
            .expect("payment service"),
            g2p: G2pService::new(
                g2p_store,
                Arc::new(BregG2pBridge::new(resolver, peer_policy)),
                Arc::new(g2p_provider),
            ),
            disbursements: Vec::new(),
        };

        let valid = crate::serve::tests::issuer_token(
            &staff,
            "at+jwt",
            crate::serve::tests::STAFF_ISSUER,
            serde_json::json!({}),
        );
        let header_map = |values: &[&[u8]]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(
                    "authorization",
                    HeaderValue::from_bytes(value).expect("header value"),
                );
            }
            headers
        };

        let lowercase = format!("bearer {valid}");
        assert!(
            caller(&state, &header_map(&[lowercase.as_bytes()]))
                .await
                .is_ok(),
            "RFC 6750 Bearer scheme matching must be case-insensitive"
        );

        let missing = caller(&state, &header_map(&[])).await.err().unwrap();
        assert_eq!(missing.code, Error::Unauthenticated);
        assert_eq!(
            missing.check.map(|note| note.check),
            Some(FailedCheck::CredentialMissing)
        );
        let basic = caller(&state, &header_map(&[b"Basic dXNlcjpwYXNz"]))
            .await
            .err()
            .unwrap();
        assert_eq!(
            basic.check.map(|note| note.check),
            Some(FailedCheck::CredentialMissing)
        );

        // Bare "Basic" (shorter than the 6-byte "Bearer" scheme) intentionally
        // follows `parse_bearer_token` (`CredentialMalformed`), while
        // "Basic <cred>" keeps `CredentialMissing`.
        for malformed in [
            &[b"Bearer first" as &[u8], b"Bearer second"][..],
            &[b"Basic"],
            &[b"Bearer"],
            &[b"Bearer "],
            &[b"Bearer  two-spaces"],
            &[b"Bearer one two"],
            &[b"Bearer one,two"],
            &[b"Bearer \xff\xfe"],
        ] {
            let refused = caller(&state, &header_map(malformed)).await.err().unwrap();
            assert_eq!(refused.code, Error::Unauthenticated, "{malformed:?}");
            assert_eq!(
                refused.check.map(|note| note.check),
                Some(FailedCheck::CredentialMalformed),
                "{malformed:?}"
            );
        }
    }

    #[tokio::test]
    async fn payment_refusal_middleware_counts_actor_kind_development_assertion_and_visibility() {
        use registry_platform_config::{Posture, SecretProvider};
        use registry_platform_testing::{
            access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
        };
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const ISSUER: &str = "https://issuer.example.test";
        const AUDIENCE: &str = "registry-adapter-test";

        let signing_key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonicalize");
        let key_file = root.join("issuer-keys.json");
        std::fs::write(&key_file, jwks_from_private_jwk(&signing_key).to_string())
            .expect("write jwks");
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod jwks");
        let resolver =
            Arc::new(SecretResolver::new([SecretProvider::File], root).expect("resolver"));
        let runtime = crate::serve::test_runtime(serde_json::json!({
            "id": "payment-refusal-unit",
            "endpoints": [{"endpoint": "tracker", "baseUrl": "https://tracker.example.invalid"}],
            "listener": {"bind": "127.0.0.1:8080"},
            "database": {
                "runtimeUrlRef": "secret:file/database-runtime",
                "migrationUrlRef": "secret:file/database-migration"
            },
            "oidc": {"issuers": {"primary": {
                "issuer": ISSUER,
                "audience": AUDIENCE,
                "jwksSource": {"type": "static", "documentRef": "secret:file/issuer-keys.json"},
                "allowedClients": ["coordinator"]
            }}},
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "audit": {"retentionDays": 90}
        }));
        let authenticator = Arc::new(
            crate::serve::authenticator(&runtime, &resolver)
                .await
                .expect("production authenticator"),
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let sign = |extra: serde_json::Value| {
            let mut claims = serde_json::json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": "workflow-service",
                "client_id": "coordinator",
                "scope": "payments:collections",
                "iat": now,
                "nbf": now,
                "exp": now + 300,
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            sign_compact_jwt_with_key(&signing_key, "at+jwt", "canary-resource-key", claims)
        };
        let marked_unlisted = sign(serde_json::json!({
            "client_id": "stranger",
            registry_platform_oidc::POSTURE_CLAIM: "development",
        }));
        let bad_actor_kind = sign(serde_json::json!({ "registry_actor_kind": 42 }));

        let recorder =
            Arc::new(registry_platform_authcommon::RefusalRecorder::new("adapter").unwrap());
        let make_app = |posture: Posture| {
            let authenticator = Arc::clone(&authenticator);
            let recorder = Arc::clone(&recorder);
            Router::new()
                .route(
                    "/auth",
                    get(move |headers: HeaderMap| {
                        let authenticator = Arc::clone(&authenticator);
                        async move {
                            let mut values = headers.get_all("authorization").iter();
                            let value = match (values.next(), values.next()) {
                                (Some(value), None) => value.to_str().ok(),
                                (None, _) => {
                                    return HttpError::refused(
                                        Error::Unauthenticated,
                                        FailedCheck::CredentialMissing,
                                    )
                                    .into_response()
                                }
                                _ => None,
                            };
                            let Some(value) = value else {
                                return HttpError::refused(
                                    Error::Unauthenticated,
                                    FailedCheck::CredentialMalformed,
                                )
                                .into_response();
                            };
                            let bearer =
                                match registry_platform_authcommon::parse_bearer_token(value) {
                                    Ok(bearer) => bearer,
                                    Err(error) => {
                                        return HttpError::refused(
                                            Error::Unauthenticated,
                                            error.failed_check(),
                                        )
                                        .into_response();
                                    }
                                };
                            match authenticator.authenticate(bearer).await {
                                Ok(_) => StatusCode::OK.into_response(),
                                Err(error) => caller_refusal_error(error).into_response(),
                            }
                        }
                    }),
                )
                .route(
                    "/visibility",
                    get(|| async {
                        HttpError::from(PaymentFailure::concealing(Error::NotFound)).into_response()
                    }),
                )
                .layer(middleware::from_fn_with_state(
                    recorder,
                    crate::metrics::record_refusals,
                ))
                .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
        };

        for (path, token, expected_status, expected_code, expect_bearer, check) in [
            (
                "/auth",
                Some(marked_unlisted),
                401,
                "adapter.payment.authentication-required",
                true,
                FailedCheck::TaskGrantClaims,
            ),
            (
                "/auth",
                Some(bad_actor_kind),
                403,
                "adapter.payment.forbidden",
                false,
                FailedCheck::ActorKind,
            ),
            (
                "/visibility",
                None,
                404,
                "adapter.payment.not-found",
                false,
                FailedCheck::Visibility,
            ),
        ] {
            for posture in [Posture::Production, Posture::Development] {
                let before = recorder.counter().get(&[check.as_str()]).unwrap_or(0);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let app = make_app(posture);
                let task = tokio::spawn(async move { axum::serve(listener, app).await });
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
                if let Some(ref bearer) = token {
                    request.push_str(&format!("Authorization: Bearer {bearer}\r\n"));
                }
                request.push_str("Connection: close\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut raw = String::new();
                stream.read_to_string(&mut raw).await.unwrap();
                task.abort();
                let (head, body) = raw.split_once("\r\n\r\n").expect("http response");
                let status: u16 = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .expect("status");
                let body: serde_json::Value = serde_json::from_str(body).expect("json body");
                assert_eq!(status, expected_status, "{posture:?} {path}");
                assert!(
                    head.to_ascii_lowercase()
                        .contains("content-type: application/problem+json"),
                    "{head}"
                );
                assert!(
                    head.to_ascii_lowercase()
                        .contains("cache-control: no-store"),
                    "{head}"
                );
                assert_eq!(
                    head.to_ascii_lowercase()
                        .contains("www-authenticate: bearer"),
                    expect_bearer,
                    "{posture:?} {path}: {head}"
                );
                assert_eq!(body["status"], expected_status, "{body}");
                assert_eq!(body["code"], expected_code, "{body}");
                assert_eq!(body["title"], expected_code, "{body}");
                assert_eq!(
                    body["type"],
                    format!(
                        "{}{expected_code}",
                        registry_adapter_core::ADAPTER_PROBLEM_TYPE_BASE
                    ),
                    "{body}"
                );
                let after = recorder.counter().get(&[check.as_str()]).unwrap_or(0);
                assert_eq!(
                    after - before,
                    1,
                    "adapter_request_refusals_total must increment for {} in {posture:?}",
                    check.as_str()
                );
                if posture == Posture::Production {
                    assert!(
                        body.get("failedCheck").is_none(),
                        "production body must not gain failedCheck: {body}"
                    );
                    assert_eq!(body.as_object().unwrap().len(), 4, "{body}");
                } else {
                    assert_eq!(
                        body.get("failedCheck").and_then(serde_json::Value::as_str),
                        Some(check.as_str()),
                        "development body must name failedCheck: {body}"
                    );
                    assert_eq!(body.as_object().unwrap().len(), 5, "{body}");
                }
            }
        }
    }

    #[test]
    fn payment_body_requires_a_closed_json_object() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let uri = Uri::from_static("/v1/payments/test/collections");
        let bill_id = "018fab00-0000-7000-8000-000000000001";
        let object = format!(r#"{{"billId":"{bill_id}","billVersion":9007199254740991}}"#);
        assert_eq!(
            body::<RequestCollection>(&headers, &uri, object.as_bytes()).ok(),
            Some(RequestCollection {
                bill_id: bill_id.parse().unwrap(),
                bill_version: 9_007_199_254_740_991,
            })
        );
        let padded = format!("\n \t{object}\r\n");
        assert!(body::<RequestCollection>(&headers, &uri, padded.as_bytes()).is_ok());

        for invalid in [
            format!(r#"["{bill_id}",1]"#),
            format!(r#"{{"billId":"{bill_id}","billVersion":1,"billVersion":2}}"#),
            format!(r#"{{"billId":"{bill_id}","billVersion":1,"amount":1}}"#),
            format!(r#"{{"billId":"{bill_id}","billVersion":"1"}}"#),
            format!("{object} null"),
            format!("\u{000c}{object}"),
        ] {
            assert!(
                matches!(
                    body::<RequestCollection>(&headers, &uri, invalid.as_bytes()),
                    Err(HttpError {
                        code: Error::InvalidRequest,
                        ..
                    })
                ),
                "unexpected result for {invalid}"
            );
        }

        let mut at_limit = object.into_bytes();
        at_limit.resize(MAX_PAYMENT_BODY_BYTES, b' ');
        assert!(body::<RequestCollection>(&headers, &uri, &at_limit).is_ok());
        at_limit.push(b' ');
        assert!(matches!(
            body::<RequestCollection>(&headers, &uri, &at_limit),
            Err(HttpError {
                code: Error::InvalidRequest,
                ..
            })
        ));
    }

    #[test]
    fn a_released_acceptance_is_audited_under_its_attempt() {
        let collection = CollectionAccepted {
            collection_id: Uuid::new_v4(),
            bill_id: Uuid::new_v4(),
            bill_version: 1,
            binding_revision: "a".repeat(64),
            simulation: true,
        };
        let disbursement = DisbursementAccepted {
            disbursement_id: Uuid::new_v4(),
            instruction_record_id: Uuid::new_v4(),
            instruction_id: Uuid::new_v4(),
            instruction_version: 1,
            binding_revision: "b".repeat(64),
            simulation: false,
        };
        assert_eq!(
            audited_attempt::<_, Error>(&Ok(collection.clone())),
            Some(collection.collection_id)
        );
        assert_eq!(
            audited_attempt::<_, Error>(&Ok(disbursement.clone())),
            Some(disbursement.disbursement_id)
        );
        assert_eq!(
            audited_attempt::<CollectionAccepted, Error>(&Err(Error::OutcomeUnknown)),
            None
        );
    }

    #[test]
    fn startup_auth_match_is_exact_for_each_generic_payment_direction() {
        let pack = PaymentProviderPack::from_yaml(
            format!(
                r#"apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1
kind: AdapterPaymentProviderPack
id: auth-contract
version: '1'
connector: adapter-payment-http/v1
capabilities: [collection, disbursement]
mapping:
  collection:
    auth: bearer
    submit:
      path: /collect
      request: {{file: scripts/provider.rhai, entrypoint: collection_request}}
      response: {{file: scripts/provider.rhai, entrypoint: collection_response}}
  disbursement:
    auth: mifos-legacy-signature
    submit:
      path: /disburse
      request: {{file: scripts/provider.rhai, entrypoint: disbursement_request}}
      response: {{file: scripts/provider.rhai, entrypoint: disbursement_response}}
  scripts:
    - path: scripts/provider.rhai
      digest: sha256:{}
"#,
                "0".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap();
        let mapping = pack.mapping.as_ref().unwrap();
        assert!(mapping_auth_matches(
            mapping.collection.as_ref(),
            PaymentProviderAuth::Bearer,
        ));
        assert!(!mapping_auth_matches(
            mapping.collection.as_ref(),
            PaymentProviderAuth::MifosLegacySignature,
        ));
        assert!(mapping_auth_matches(
            mapping.disbursement.as_ref(),
            PaymentProviderAuth::MifosLegacySignature,
        ));
        assert!(!mapping_auth_matches(
            mapping.disbursement.as_ref(),
            PaymentProviderAuth::Bearer,
        ));
        assert!(!mapping_auth_matches(None, PaymentProviderAuth::Bearer));
    }

    #[test]
    fn startup_accepts_only_authentication_profiles_with_host_implementations() {
        assert!(live_disbursement_auth_supported(
            PaymentProviderAuth::Bearer
        ));
        assert!(live_disbursement_auth_supported(
            PaymentProviderAuth::MifosLegacySignature
        ));
    }

    #[test]
    fn startup_keeps_multiple_exact_pack_pins_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let pack_bytes = |version: &str| {
            format!(
                "apiVersion: {}\nkind: {}\nid: sample-payments\nversion: '{version}'\nconnector: simulator-p2g/v1\ncapabilities: [collection]\n",
                super::super::pack::API_VERSION,
                super::super::pack::KIND,
            )
            .into_bytes()
        };
        let first = directory.path().join("first.yaml");
        let second = directory.path().join("second.yaml");
        let first_bytes = pack_bytes("1");
        let second_bytes = pack_bytes("2");
        std::fs::write(&first, &first_bytes).unwrap();
        std::fs::write(&second, &second_bytes).unwrap();
        let loaded = load_provider_packs(&[first.clone(), second.clone()]).unwrap();
        let pin = |version: &str, bytes: &[u8]| super::super::pack::ProviderPackPin {
            id: "sample-payments".to_owned(),
            version: version.to_owned(),
            digest: registry_platform_config::sha256_uri(bytes),
        };
        assert_eq!(
            loaded.for_pin(&pin("1", &first_bytes)).unwrap().version,
            "1"
        );
        assert_eq!(
            loaded.for_pin(&pin("2", &second_bytes)).unwrap().version,
            "2"
        );
        assert!(loaded.for_pin(&pin("3", &first_bytes)).is_err());
        assert!(load_provider_packs(&[first.clone(), first]).is_err());
        assert!(load_provider_packs(&vec![second; MAX_PAYMENT_PROVIDER_PACKS + 1]).is_err());
    }
}
