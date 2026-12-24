// SPDX-License-Identifier: Apache-2.0
//! Bounded product bindings over maintained Registry clients.

use std::{collections::BTreeMap, future::Future, path::Path, sync::Arc, time::Duration};

use async_trait::async_trait;
use registry_breg_client::{
    BRegActorStatement, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig,
    BaseRegistryClientError, MAX_BREG_METADATA_BYTES,
};
use registry_casework_client::{CaseworkClient, CaseworkClientConfig, CaseworkTaskAssertionSource};
use registry_messaging_client::{
    MessagingClient, MessagingClientConfig, MessagingClientError, ProblemCode, SubmitMessageRequest,
};
use registry_payment_client::{
    CollectionAccepted, CollectionState, CollectionStatus, DisbursementAccepted, DisbursementState,
    DisbursementStatus, PaymentClient, PaymentClientConfig, PaymentClientError, PaymentProblemCode,
    PaymentProtocolFailure, ReadCollection, ReadDisbursement, RecordProviderConfirmation,
    RecordReceipt, RequestCollection, RequestDisbursement,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::{
    client::{
        BearerToken, PrivateKeyJwt, PrivateKeyJwtConfig, TokenError, TokenProvider, TransportKind,
    },
    ExchangeAuthorization, ExchangeContext, FetchUrlPolicy, PeerPolicy,
};
use registry_scheduling_client::{
    AdmissionRequest, AvailabilityPreviewRequest, AvailabilitySelection, CancelAppointmentRequest,
    CreateAppointmentRequest, ProblemCode as SchedulingProblemCode, RescheduleAppointmentRequest,
    SchedulingAuth, SchedulingClient, SchedulingClientConfig, SchedulingClientError,
    MAXIMUM_BOOKING_DURATION_MINUTES,
};
use serde::{de::DeserializeOwned, Deserialize};
use url::Url;
use uuid::Uuid;

use crate::{
    definition::CallAs,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, CompletionObservation, Operation,
        ReadyCall, ReconciliationOutcome,
    },
    CoordinatorError, Result,
};

const FILE_BOUND: u64 = crate::operations::MAXIMUM_HTTP_RESPONSE_BYTES;
const REQUEST_TIMEOUT: Duration =
    Duration::from_millis(crate::operations::HTTP_REQUEST_TIMEOUT_MILLISECONDS);

pub use crate::runtime::{
    AuthorizationConfig, ConnectionConfig, Product, RuntimeConfig, TaskAuthorityConfig,
};

enum Connection {
    Breg {
        client: Box<BaseRegistryClient>,
        /// The provider of the client, which keeps the token of its last call.
        tokens: Arc<dyn TokenProvider>,
        options: BRegRecordOptions,
        profile: String,
    },
    BregTask(Box<TaskConnection>),
    Scheduling(Box<SchedulingConnection>),
    Messaging {
        client: MessagingClient,
        tokens: Arc<PrivateKeyJwt>,
    },
    Payments(Box<PaymentConnection>),
    Casework(Box<crate::review::CaseworkConnection>),
    External(Box<crate::external_http::ExternalHttpConnection>),
    /// One bound service function, reached only by `service.invoke-function/v1`.
    ServiceFunction(Box<crate::external_http::ExternalHttpConnection>),
    Decision(Box<crate::decision::DecisionConnection>),
    Evidence(crate::evidence::EvidenceConnection),
}

struct SchedulingConnection {
    client: SchedulingClient,
    authorization: AuthorizationConfig,
    key: PrivateJwk,
    standing: Option<Arc<PrivateKeyJwt>>,
    observation: Option<Arc<PrivateKeyJwt>>,
}

struct PaymentConnection {
    client: PaymentClient,
    tokens: Arc<PrivateKeyJwt>,
    result_check_seconds: u32,
}

struct TaskConnection {
    peer_policy: PeerPolicy,
    base_url: Url,
    options: BRegRecordOptions,
    authorization: AuthorizationConfig,
    key: PrivateJwk,
}

pub struct HttpAdapters {
    event_keys: crate::event_trigger::EventKeys,
    connections: BTreeMap<String, Connection>,
    digest: String,
    config: RuntimeConfig,
}

pub(crate) fn peer_policy(posture: registry_platform_config::Posture) -> PeerPolicy {
    PeerPolicy::from_posture(posture)
}

fn config_error() -> CoordinatorError {
    CoordinatorError::new(
        "adapter.configuration",
        "product binding or secret-file configuration is invalid",
    )
}

// Destinations are explicit, reviewed deployment bindings. Institutional peers
// may use private HTTPS networks; all token requests remain DNS-pinned and
// reject metadata addresses. Cleartext remains numeric loopback only. An
// endpoint the Coordinator would not admit gets the strict policy, which
// refuses it again at request time.
fn configured_endpoint_policy(endpoint: &Url) -> FetchUrlPolicy {
    crate::outbound::select_endpoint(endpoint).map_or_else(FetchUrlPolicy::strict, |selected| {
        crate::outbound::fetch_policy(&selected)
    })
}

fn tokens(
    auth: &AuthorizationConfig,
    key: PrivateJwk,
    resource: &str,
    scopes: &[String],
) -> std::result::Result<PrivateKeyJwt, TokenError> {
    let config = PrivateKeyJwtConfig::new(auth.token_endpoint.clone(), &auth.client_id, key)
        .with_audience(&auth.client_assertion_audience)
        .with_resource(resource)
        .with_scopes(scopes.iter().cloned())
        .with_fetch_url_policy(configured_endpoint_policy(&auth.token_endpoint))
        .with_attempt_timeout(REQUEST_TIMEOUT)
        .with_connect_timeout(Duration::from_millis(
            crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
        ));
    PrivateKeyJwt::new(config)
}

fn breg_client(
    url: Url,
    tokens: Arc<dyn TokenProvider>,
    peer_policy: PeerPolicy,
) -> std::result::Result<BaseRegistryClient, BaseRegistryClientError> {
    BaseRegistryClient::new(
        BaseRegistryClientConfig::new(url, peer_policy)
            .with_token_provider(tokens)
            .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
            .with_attempt_timeout(REQUEST_TIMEOUT)
            .with_connect_timeout(Duration::from_millis(
                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
            ))
            .with_maximum_response_bytes(FILE_BOUND),
    )
}

// Caller-filtered control metadata may describe many unrelated operations.
// Keep its native finite ceiling separate from business response payloads.
pub(crate) fn breg_metadata_client(
    client: &BaseRegistryClient,
) -> std::result::Result<BaseRegistryClient, BaseRegistryClientError> {
    client.with_maximum_response_bytes(MAX_BREG_METADATA_BYTES as u64)
}

fn stated_breg_client(
    client: &BaseRegistryClient,
    caller: AttemptCaller<'_>,
) -> std::result::Result<BaseRegistryClient, CallOutcome> {
    let AttemptCaller::Party {
        party,
        subject,
        run_id,
        step,
        number,
    } = caller
    else {
        return Err(refused("operation-unbound"));
    };
    let attempt = u32::try_from(number).map_err(|_| refused("invalid-command"))?;
    BRegActorStatement::new(party, subject)
        .and_then(|statement| statement.with_run(&run_id.to_string(), step, attempt))
        .and_then(|statement| client.with_actor_statement(statement))
        .map_err(|error| read_failure(error, CallAs::Party))
}

fn pinned_breg_mutation(request: &CallRequest) -> bool {
    matches!(
        request.operation,
        Operation::InvokeBregAction
            | Operation::StartProposal
            | Operation::SubmitProposal
            | Operation::CancelProposal
    ) && request.operation_contract.is_some()
}

impl HttpAdapters {
    /// The current metadata of a BReg connection and the profile that sees it.
    pub(crate) async fn breg_contracts(
        &self,
        connection: &str,
    ) -> std::result::Result<(registry_breg_client::BRegMetadata, String), CallOutcome> {
        match self.connections.get(connection) {
            Some(Connection::Breg {
                client, profile, ..
            }) => Ok((
                crate::breg_action::metadata(client, profile).await?,
                profile.clone(),
            )),
            _ => Err(refused("operation-unbound")),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::new(&RuntimeConfig::load(path)?)
    }

    pub fn new(config: &RuntimeConfig) -> Result<Self> {
        config.validate()?;
        Self::with_event_keys(config, crate::event_trigger::resolve_keys(config)?)
    }

    pub(crate) fn with_event_keys(
        config: &RuntimeConfig,
        event_keys: crate::event_trigger::EventKeys,
    ) -> Result<Self> {
        config.validate()?;
        config.validate_evidence_targets()?;
        let peer_policy = peer_policy(config.posture());
        let secrets = Arc::new(
            config
                .secret_providers
                .resolver(config.development.as_ref())
                .map_err(|_| config_error())?,
        );
        distinct_function_keys(config, &secrets)?;
        let mut connections = BTreeMap::new();
        for (name, configured) in &config.connections {
            if let Some(binding) = configured.external_http() {
                let provider: Option<Arc<dyn TokenProvider>> = match &binding.authorization {
                    Some(auth) => {
                        let key_bytes = secrets
                            .resolve_reference(&auth.signing_key_ref)
                            .map_err(|_| config_error())?;
                        let key_text = std::str::from_utf8(key_bytes.expose_secret())
                            .map_err(|_| config_error())?;
                        let key = PrivateJwk::parse(key_text).map_err(|_| config_error())?;
                        Some(Arc::new(
                            tokens(auth, key, &auth.resource, &auth.scopes)
                                .map_err(|_| config_error())?,
                        ))
                    }
                    None => None,
                };
                let connection =
                    crate::external_http::ExternalHttpConnection::new(binding, provider)?;
                connections.insert(name.clone(), Connection::External(Box::new(connection)));
                continue;
            }
            if let Some(binding) = configured.service_function() {
                let provider: Arc<dyn TokenProvider> =
                    match (&binding.authorization, &binding.host_key_ref) {
                        (Some(auth), None) => {
                            let key_bytes = secrets
                                .resolve_reference(&auth.signing_key_ref)
                                .map_err(|_| config_error())?;
                            let key_text = std::str::from_utf8(key_bytes.expose_secret())
                                .map_err(|_| config_error())?;
                            let key = PrivateJwk::parse(key_text).map_err(|_| config_error())?;
                            Arc::new(
                                tokens(auth, key, &auth.resource, &auth.scopes)
                                    .map_err(|_| config_error())?,
                            )
                        }
                        (None, Some(reference)) => {
                            let key = secrets
                                .resolve_reference(reference)
                                .map_err(|_| config_error())?;
                            let text = std::str::from_utf8(key.expose_secret())
                                .map_err(|_| config_error())?;
                            Arc::new(
                                registry_platform_httputil::client::StaticToken::new(
                                    text.trim_end_matches('\n'),
                                )
                                .map_err(|_| config_error())?,
                            )
                        }
                        _ => return Err(config_error()),
                    };
                let connection = crate::external_http::ExternalHttpConnection::service_function(
                    binding, provider,
                )?;
                connections.insert(
                    name.clone(),
                    Connection::ServiceFunction(Box::new(connection)),
                );
                continue;
            }
            if let ConnectionConfig::Evidence(binding) = configured {
                let connection = crate::evidence::EvidenceConnection::new(
                    binding,
                    Arc::clone(&secrets),
                    peer_policy,
                )?;
                connections.insert(name.clone(), Connection::Evidence(connection));
                continue;
            }
            if let Some(binding) = configured.decision() {
                let connection =
                    crate::decision::DecisionConnection::new(binding, Arc::clone(&secrets))?;
                connections.insert(name.clone(), Connection::Decision(Box::new(connection)));
                continue;
            }
            let binding = configured.product_binding().ok_or_else(config_error)?;
            let auth = binding.authorization.clone();
            let key_bytes = secrets
                .resolve_reference(&auth.signing_key_ref)
                .map_err(|_| config_error())?;
            let key_text =
                std::str::from_utf8(key_bytes.expose_secret()).map_err(|_| config_error())?;
            let key = PrivateJwk::parse(key_text).map_err(|_| config_error())?;
            let observation = if let Some(observation) = &binding.observation_authorization {
                let bytes = secrets
                    .resolve_reference(&observation.signing_key_ref)
                    .map_err(|_| config_error())?;
                let text =
                    std::str::from_utf8(bytes.expose_secret()).map_err(|_| config_error())?;
                let observation_key = PrivateJwk::parse(text).map_err(|_| config_error())?;
                Some(Arc::new(
                    tokens(
                        observation,
                        observation_key,
                        &observation.resource,
                        &observation.scopes,
                    )
                    .map_err(|_| config_error())?,
                ))
            } else {
                None
            };
            let connection = match binding.product {
                Product::Breg => {
                    let profile = binding.profile.cloned().ok_or_else(config_error)?;
                    let options = BRegRecordOptions::default()
                        .access_profile(&profile)
                        .map_err(|_| config_error())?;
                    if auth.task_authority.is_some() {
                        Connection::BregTask(Box::new(TaskConnection {
                            peer_policy,
                            base_url: binding.base_url.clone(),
                            options,
                            authorization: auth,
                            key,
                        }))
                    } else {
                        let tokens = Arc::new(
                            tokens(&auth, key, &auth.resource, &auth.scopes)
                                .map_err(|_| config_error())?,
                        );
                        Connection::Breg {
                            client: Box::new(
                                breg_client(binding.base_url.clone(), tokens.clone(), peer_policy)
                                    .map_err(|_| config_error())?,
                            ),
                            tokens,
                            options,
                            profile,
                        }
                    }
                }
                Product::Scheduling => {
                    let standing = if auth.task_authority.is_none() {
                        Some(Arc::new(
                            tokens(&auth, key.clone(), &auth.resource, &auth.scopes)
                                .map_err(|_| config_error())?,
                        ))
                    } else {
                        None
                    };
                    let client = SchedulingClient::new(
                        SchedulingClientConfig::new(binding.base_url.clone(), peer_policy)
                            .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
                            .with_attempt_timeout(REQUEST_TIMEOUT)
                            .with_connect_timeout(Duration::from_millis(
                                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
                            ))
                            .with_maximum_response_bytes(FILE_BOUND),
                    )
                    .map_err(|_| config_error())?;
                    Connection::Scheduling(Box::new(SchedulingConnection {
                        client,
                        authorization: auth,
                        key,
                        standing,
                        observation,
                    }))
                }
                Product::Messaging => {
                    let tokens = Arc::new(
                        tokens(&auth, key, &auth.resource, &auth.scopes)
                            .map_err(|_| config_error())?,
                    );
                    let client = MessagingClient::new(
                        MessagingClientConfig::new(binding.base_url.clone(), peer_policy)
                            .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
                            .with_attempt_timeout(REQUEST_TIMEOUT)
                            .with_connect_timeout(Duration::from_millis(
                                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
                            ))
                            .with_maximum_response_bytes(FILE_BOUND),
                    )
                    .map_err(|_| config_error())?;
                    Connection::Messaging { client, tokens }
                }
                Product::Payments => {
                    let tokens = Arc::new(
                        tokens(&auth, key, &auth.resource, &auth.scopes)
                            .map_err(|_| config_error())?,
                    );
                    let payment_connection = binding
                        .payment_connection
                        .cloned()
                        .ok_or_else(config_error)?;
                    let client = PaymentClient::new(
                        PaymentClientConfig::new(
                            binding.base_url.clone(),
                            payment_connection,
                            peer_policy,
                        )
                        .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
                        .with_attempt_timeout(REQUEST_TIMEOUT)
                        .with_connect_timeout(Duration::from_millis(
                            crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
                        ))
                        .with_maximum_response_bytes(FILE_BOUND),
                    )
                    .map_err(|_| config_error())?;
                    Connection::Payments(Box::new(PaymentConnection {
                        client,
                        tokens,
                        result_check_seconds: binding.result_check_seconds.map_or(
                            crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
                            registry_platform_yaml::BoundedU32::get,
                        ),
                    }))
                }
                Product::Casework => {
                    let result_check_seconds = binding.result_check_seconds.map_or(
                        crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
                        registry_platform_yaml::BoundedU32::get,
                    );
                    let completion = binding
                        .completion
                        .map(|completion| {
                            let ingress = crate::event_trigger::IngressKeys::resolve(
                                &secrets,
                                format!("connections.{name}.completion"),
                                &completion.hmac_sha256_key_ref,
                                completion.previous_hmac_sha256_key_ref.as_ref(),
                                |path, advice| {
                                    config_error()
                                        .at("runtime.yaml", crate::runtime::pointer(path))
                                        .suggest(advice)
                                },
                            )?;
                            Ok(crate::review::CompletionSender {
                                ingress,
                                recipient: completion.recipient_binding.clone(),
                            })
                        })
                        .transpose()?;
                    let tokens = tokens(&auth, key, &auth.resource, &auth.scopes)
                        .map_err(|_| config_error())?;
                    let client = CaseworkClient::new(
                        CaseworkClientConfig::new(binding.base_url.clone(), peer_policy)
                            .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
                            .with_attempt_timeout(REQUEST_TIMEOUT)
                            .with_connect_timeout(Duration::from_millis(
                                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
                            ))
                            .with_maximum_response_bytes(FILE_BOUND),
                    )
                    .map_err(|_| config_error())?;
                    Connection::Casework(Box::new(crate::review::CaseworkConnection::new(
                        client,
                        tokens,
                        binding.profile.cloned().ok_or_else(config_error)?,
                        binding.producer.cloned().ok_or_else(config_error)?,
                        completion,
                        result_check_seconds,
                    )))
                }
            };
            connections.insert(name.clone(), connection);
        }
        let completion_keys = connections
            .values()
            .filter_map(|connection| match connection {
                Connection::Casework(connection) => connection.completion(),
                _ => None,
            });
        registry_platform_crypto::delivery_signature::distinct_delivery_keys(
            event_keys
                .values()
                .flat_map(|keys| keys.labelled())
                .chain(completion_keys.flat_map(|sender| sender.ingress.labelled())),
        )
        .map_err(|error| crate::event_trigger::duplicate_key(error.first(), error.second()))?;
        let digest = config.binding_digest()?;
        Ok(Self {
            event_keys,
            connections,
            digest,
            config: config.clone(),
        })
    }
}

/// A service function host never holds a key this runtime file gives
/// something else, even under another secret reference: a JWK is compared by
/// its RFC 7638 thumbprint, any other key by a digest of its bytes. The
/// refusal names the two locations and no key value.
fn distinct_function_keys(
    config: &RuntimeConfig,
    secrets: &registry_platform_config::SecretResolver,
) -> Result<()> {
    use sha2::Digest as _;
    // Key files may hold binary material with NUL bytes, so compare bytes.
    let identity = |reference: &registry_platform_config::SecretReference| -> Result<String> {
        let secret = secrets
            .resolve_binary_reference(reference)
            .map_err(|_| config_error())?;
        let bytes = secret.expose_secret();
        let jwk = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| PrivateJwk::parse(text).ok())
            .and_then(|key| key.public().jkt().ok());
        // A host key is sent without its trailing newlines, so bytes compare
        // in that form: a file differing only by them holds the same key.
        let trimmed = bytes
            .iter()
            .rposition(|byte| *byte != b'\n')
            .map_or(&bytes[..0], |last| &bytes[..=last]);
        Ok(match jwk {
            Some(thumbprint) => format!("jwk:{thumbprint}"),
            None => format!("bytes:{}", hex::encode(sha2::Sha256::digest(trimmed))),
        })
    };
    let mut functions = Vec::new();
    for (name, configured) in &config.connections {
        if let Some(function) = configured.service_function() {
            for reference in function
                .authorization
                .as_ref()
                .map(|auth| &auth.signing_key_ref)
                .into_iter()
                .chain(function.host_key_ref.as_ref())
            {
                functions.push((name, identity(reference)?));
            }
        }
    }
    if functions.is_empty() {
        return Ok(());
    }
    let mut others = Vec::new();
    for (location, reference) in config.other_key_references() {
        others.push((location, identity(reference)?));
    }
    for (function, key) in &functions {
        if let Some((other, _)) = others.iter().find(|(_, value)| value == key) {
            return Err(CoordinatorError::new(
                "coordinator.runtime-config.refused",
                format!("connection {function} and {other} resolve to the same key; a service function host must hold a key nothing else in this runtime uses"),
            )
            .at("runtime.yaml", format!("/connections/{function}"))
            .suggest(format!("Give connections.{function} its own key, distinct from {other}.")));
        }
    }
    Ok(())
}

/// A command to a maintained product, signed in as `caller`. A Proposal submit
/// writes twice.
pub(crate) fn product_call<'a>(
    operation: Operation,
    caller: Option<[u8; 32]>,
    call: impl Future<Output = CallOutcome> + Send + 'a,
) -> ReadyCall<'a> {
    let writes = if operation == Operation::SubmitProposal {
        2
    } else {
        1
    };
    ReadyCall::new(operation, REQUEST_TIMEOUT * writes, call).signed_in_as(caller)
}

pub(crate) fn command_input<T: DeserializeOwned>(
    request: &CallRequest,
) -> std::result::Result<T, CallOutcome> {
    serde_json::from_value(request.input.clone()).map_err(|_| refused("invalid-command"))
}

pub(crate) fn command_key(request: &CallRequest) -> std::result::Result<&str, CallOutcome> {
    request
        .idempotency_key
        .as_deref()
        .filter(|key| valid_key(key))
        .ok_or_else(|| refused("invalid-command"))
}

pub(crate) fn refused(code: &str) -> CallOutcome {
    CallOutcome::Refused {
        code: code.to_owned(),
    }
}
pub(crate) fn retryable(code: &str) -> CallOutcome {
    CallOutcome::Retryable {
        code: code.to_owned(),
        retry_after: None,
    }
}
/// A product rate limit, carrying the bounded wait its client read from
/// `Retry-After` as the floor for the next automatic attempt.
fn rate_limited(retry_after_seconds: Option<u64>) -> CallOutcome {
    CallOutcome::Retryable {
        code: "rate-limited".to_owned(),
        retry_after: retry_after_seconds.map(Duration::from_secs),
    }
}

pub(crate) fn token_failure(error: &TokenError) -> CallOutcome {
    match error {
        TokenError::Transport { .. } | TokenError::Unavailable => {
            retryable("credential-unavailable")
        }
        TokenError::Protocol {
            status: 408 | 429 | 500..=599,
        } => retryable("credential-unavailable"),
        _ => refused("credential-refused"),
    }
}

async fn payment_token(
    connection: &PaymentConnection,
) -> std::result::Result<BearerToken, CallOutcome> {
    connection
        .tokens
        .bearer_token()
        .await
        .map_err(|error| token_failure(&error))
}

fn payment_failure(error: PaymentClientError, operation: Operation) -> CallOutcome {
    if matches!(
        &error,
        PaymentClientError::Problem {
            code: PaymentProblemCode::ReceiptExpired,
            ..
        }
    ) && matches!(
        operation,
        Operation::RequestCollection | Operation::RequestDisbursement
    ) {
        return CallOutcome::ReceiptExpired;
    }
    if operation.has_dispatch_risk() && error.is_outcome_unknown() {
        return CallOutcome::Uncertain {
            code: match error {
                PaymentClientError::Protocol {
                    failure: PaymentProtocolFailure::Correlation,
                    ..
                } => "payment-correlation-mismatch",
                PaymentClientError::Problem {
                    code:
                        PaymentProblemCode::ReceiptUnresolved
                        | PaymentProblemCode::RecoveryHeld
                        | PaymentProblemCode::OutcomeUnknown,
                    ..
                } => "payment-unknown",
                PaymentClientError::Problem {
                    code: PaymentProblemCode::ProviderProtocol,
                    ..
                } => "payment-invalid-response",
                PaymentClientError::Protocol { .. } | PaymentClientError::DevelopmentPeer => {
                    "payment-invalid-response"
                }
                _ => "transport-uncertain",
            }
            .into(),
        };
    }
    match error {
        PaymentClientError::Transport { .. }
        | PaymentClientError::Problem {
            code: PaymentProblemCode::Unavailable,
            ..
        } => retryable("transport-unavailable"),
        PaymentClientError::Problem {
            code: PaymentProblemCode::Unauthenticated | PaymentProblemCode::Forbidden,
            ..
        } => refused("product-forbidden"),
        PaymentClientError::Problem {
            code: PaymentProblemCode::NotFound,
            ..
        } => refused("product-not-found"),
        PaymentClientError::Problem {
            code:
                PaymentProblemCode::ReceiptUnresolved
                | PaymentProblemCode::RecoveryHeld
                | PaymentProblemCode::OutcomeUnknown,
            ..
        } => refused("payment-unknown"),
        PaymentClientError::Protocol {
            failure: PaymentProtocolFailure::Correlation,
            ..
        } => refused("payment-correlation-mismatch"),
        PaymentClientError::InvalidRequest { .. } => refused("invalid-command"),
        PaymentClientError::Protocol { .. }
        | PaymentClientError::DevelopmentPeer
        | PaymentClientError::Problem {
            code: PaymentProblemCode::ProviderProtocol,
            ..
        } => refused("payment-invalid-response"),
        PaymentClientError::Configuration { .. }
        | PaymentClientError::Problem {
            code:
                PaymentProblemCode::InvalidRequest
                | PaymentProblemCode::Conflict
                | PaymentProblemCode::ReceiptExpired,
            ..
        } => refused("product-refused"),
        _ if operation.has_dispatch_risk() => CallOutcome::Uncertain {
            code: "payment-unknown".into(),
        },
        _ => refused("payment-unknown"),
    }
}

fn payment_success<T: serde::Serialize>(value: T, operation: Operation) -> CallOutcome {
    match serde_json::to_value(value) {
        Ok(value) => CallOutcome::Success(value),
        Err(_) if operation.has_dispatch_risk() => CallOutcome::Uncertain {
            code: "payment-invalid-response".into(),
        },
        Err(_) => refused("payment-invalid-response"),
    }
}

async fn payment_read(connection: &PaymentConnection, request: &CallRequest) -> CallOutcome {
    let token = match payment_token(connection).await {
        Ok(token) => token,
        Err(outcome) => return outcome,
    };
    match request.operation {
        Operation::ReadCollection => {
            let input: ReadCollection = match serde_json::from_value(request.input.clone()) {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            if request.idempotency_key.is_some() {
                return refused("invalid-command");
            }
            match connection.client.read_collection(&token, &input).await {
                Ok(answer) => payment_success(answer.value, request.operation),
                Err(error) => payment_failure(error, request.operation),
            }
        }
        Operation::ReadDisbursement => {
            let input: ReadDisbursement = match serde_json::from_value(request.input.clone()) {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            if request.idempotency_key.is_some() {
                return refused("invalid-command");
            }
            match connection.client.read_disbursement(&token, &input).await {
                Ok(answer) => payment_success(answer.value, request.operation),
                Err(error) => payment_failure(error, request.operation),
            }
        }
        _ => refused("operation-unbound"),
    }
}

/// A payment command, signed in. The token goes with the call.
async fn ready_payment<'a>(
    connection: &'a PaymentConnection,
    request: &'a CallRequest,
) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
    let operation = request.operation;
    let client = &connection.client;
    let key = command_key(request)?;
    Ok(match operation {
        Operation::RequestCollection => {
            let input: RequestCollection = command_input(request)?;
            let token = payment_token(connection).await?;
            product_call(operation, token.caller_digest(), async move {
                match client.request_collection(&token, key, &input).await {
                    Ok(answer) => payment_success(answer.value, operation),
                    Err(error) => payment_failure(error, operation),
                }
            })
        }
        Operation::RecordReceipt => {
            let input: RecordReceipt = command_input(request)?;
            let token = payment_token(connection).await?;
            product_call(operation, token.caller_digest(), async move {
                match client.record_receipt(&token, key, &input).await {
                    Ok(answer) => payment_success(answer.value, operation),
                    Err(error) => payment_failure(error, operation),
                }
            })
        }
        Operation::RequestDisbursement => {
            let input: RequestDisbursement = command_input(request)?;
            let token = payment_token(connection).await?;
            product_call(operation, token.caller_digest(), async move {
                match client.request_disbursement(&token, key, &input).await {
                    Ok(answer) => payment_success(answer.value, operation),
                    Err(error) => payment_failure(error, operation),
                }
            })
        }
        Operation::RecordProviderConfirmation => {
            let input: RecordProviderConfirmation = command_input(request)?;
            let token = payment_token(connection).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .record_provider_confirmation(&token, key, &input)
                    .await
                {
                    Ok(answer) => payment_success(answer.value, operation),
                    Err(error) => payment_failure(error, operation),
                }
            })
        }
        _ => return Err(refused("operation-unbound")),
    })
}

fn disbursement_acceptance(status: &DisbursementStatus) -> DisbursementAccepted {
    DisbursementAccepted {
        disbursement_id: status.disbursement_id,
        instruction_record_id: status.instruction_record_id,
        instruction_id: status.instruction_id,
        instruction_version: status.instruction_version,
        binding_revision: status.binding_revision.clone(),
        simulation: status.simulation,
    }
}

fn payment_disbursement_accepted(
    operation: Operation,
    value: &serde_json::Value,
) -> Option<DisbursementAccepted> {
    match operation {
        Operation::RequestDisbursement => serde_json::from_value(value.clone()).ok(),
        Operation::ReadDisbursement => serde_json::from_value::<DisbursementStatus>(value.clone())
            .ok()
            .map(|status| disbursement_acceptance(&status)),
        _ => None,
    }
}

async fn payment_disbursement_observe(
    connection: &PaymentConnection,
    request: &CallRequest,
    accepted: &serde_json::Value,
) -> CompletionObservation {
    let Some(expected) = payment_disbursement_accepted(request.operation, accepted)
        .filter(|accepted| accepted.validate().is_ok())
    else {
        return CompletionObservation::Hold {
            code: "payment-invalid-response".into(),
        };
    };
    let token = match connection.tokens.bearer_token().await {
        Ok(token) => token,
        Err(_) => {
            return CompletionObservation::Retryable {
                code: "completion-unavailable".into(),
                retry_after: None,
            }
        }
    };
    match connection
        .client
        .read_disbursement(
            &token,
            &ReadDisbursement {
                disbursement_id: expected.disbursement_id,
            },
        )
        .await
    {
        Ok(answer) if disbursement_acceptance(&answer.value) != expected => {
            CompletionObservation::Hold {
                code: "payment-correlation-mismatch".into(),
            }
        }
        Ok(answer) => match answer.value.state {
            DisbursementState::Accepted
            | DisbursementState::Pending
            | DisbursementState::Unknown => CompletionObservation::Pending { retry_after: None },
            DisbursementState::ProviderConfirmed | DisbursementState::Failed => {
                match serde_json::to_value(answer.value) {
                    Ok(value) => CompletionObservation::Settled(value),
                    Err(_) => CompletionObservation::Hold {
                        code: "payment-invalid-response".into(),
                    },
                }
            }
        },
        Err(PaymentClientError::Transport { .. })
        | Err(PaymentClientError::Problem {
            code: PaymentProblemCode::Unavailable,
            ..
        }) => CompletionObservation::Retryable {
            code: "completion-unavailable".into(),
            retry_after: None,
        },
        Err(PaymentClientError::Protocol {
            failure: PaymentProtocolFailure::Correlation,
            ..
        }) => CompletionObservation::Hold {
            code: "payment-correlation-mismatch".into(),
        },
        Err(_) => CompletionObservation::Hold {
            code: "payment-unknown".into(),
        },
    }
}

fn payment_accepted(operation: Operation, value: &serde_json::Value) -> Option<CollectionAccepted> {
    match operation {
        Operation::RequestCollection => serde_json::from_value(value.clone()).ok(),
        Operation::ReadCollection => serde_json::from_value::<CollectionStatus>(value.clone())
            .ok()
            .map(|status| status.acceptance()),
        _ => None,
    }
}

async fn payment_observe(
    connection: &PaymentConnection,
    request: &CallRequest,
    accepted: &serde_json::Value,
) -> CompletionObservation {
    let Some(expected) = payment_accepted(request.operation, accepted)
        .filter(|accepted| accepted.validate().is_ok())
    else {
        return CompletionObservation::Hold {
            code: "payment-invalid-response".into(),
        };
    };
    let token = match connection.tokens.bearer_token().await {
        Ok(token) => token,
        Err(_) => {
            return CompletionObservation::Retryable {
                code: "completion-unavailable".into(),
                retry_after: None,
            }
        }
    };
    match connection
        .client
        .read_collection(
            &token,
            &ReadCollection {
                collection_id: expected.collection_id,
            },
        )
        .await
    {
        Ok(answer) if answer.value.acceptance() != expected => CompletionObservation::Hold {
            code: "payment-correlation-mismatch".into(),
        },
        Ok(answer) => match answer.value.state {
            CollectionState::Accepted | CollectionState::Pending | CollectionState::Unknown => {
                CompletionObservation::Pending { retry_after: None }
            }
            CollectionState::Confirmed | CollectionState::Failed => {
                match serde_json::to_value(answer.value) {
                    Ok(value) => CompletionObservation::Settled(value),
                    Err(_) => CompletionObservation::Hold {
                        code: "payment-invalid-response".into(),
                    },
                }
            }
        },
        Err(PaymentClientError::Transport { .. })
        | Err(PaymentClientError::Problem {
            code: PaymentProblemCode::Unavailable,
            ..
        }) => CompletionObservation::Retryable {
            code: "completion-unavailable".into(),
            retry_after: None,
        },
        Err(PaymentClientError::Protocol {
            failure: PaymentProtocolFailure::Correlation,
            ..
        }) => CompletionObservation::Hold {
            code: "payment-correlation-mismatch".into(),
        },
        Err(_) => CompletionObservation::Hold {
            code: "payment-unknown".into(),
        },
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ReadRequest {
    collection: String,
    record_id: String,
    #[serde(default)]
    grant: Option<GrantReference>,
}

/// An approval reference, never an assertion or bearer credential. The shared
/// Casework source requires the signed authority's original deadline to match.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct GrantReference {
    id: Uuid,
    expires_at: i64,
}

fn task_provider(
    auth: &AuthorizationConfig,
    key: &PrivateJwk,
    grant: &GrantReference,
    peer_policy: PeerPolicy,
) -> std::result::Result<ExchangeAuthorization, CallOutcome> {
    let authority = auth
        .task_authority
        .as_ref()
        .ok_or_else(|| refused("invalid-command"))?;
    let context = ExchangeContext::grant(
        &authority.issuer,
        &authority.subject,
        &authority.exchange_audience,
        grant.id.to_string(),
        grant.expires_at,
        grant.id.to_string(),
    )
    .map_err(|error| token_failure(&error))?;
    let bootstrap = tokens(
        auth,
        key.clone(),
        &authority.bootstrap_resource,
        &["casework:grants:assert".to_owned()],
    )
    .map_err(|error| token_failure(&error))?;
    let casework = CaseworkClient::new(
        CaseworkClientConfig::new(authority.base_url.clone(), peer_policy)
            .with_maximum_mutation_retries(crate::operations::HTTP_MUTATION_RETRIES)
            .with_attempt_timeout(REQUEST_TIMEOUT)
            .with_connect_timeout(Duration::from_millis(
                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
            ))
            .with_maximum_response_bytes(FILE_BOUND),
    )
    .map_err(|_| refused("credential-configuration"))?;
    let source = CaseworkTaskAssertionSource::new(
        casework,
        bootstrap,
        grant.id,
        &authority.bootstrap_resource,
    )
    .map_err(|error| token_failure(&error))?;
    let exchange = tokens(auth, key.clone(), &auth.resource, &auth.scopes)
        .map_err(|error| token_failure(&error))?;
    // Reacquire authority for every durable attempt, including after a
    // restart. There is no standing-service fallback or cached task bearer.
    let provider = ExchangeAuthorization::from_authority(exchange, context, Arc::new(source))
        .map_err(|error| token_failure(&error))?
        .with_fetch_url_policy(configured_endpoint_policy(&auth.token_endpoint));
    Ok(provider)
}

impl TaskConnection {
    fn client(
        &self,
        grant: &GrantReference,
    ) -> std::result::Result<BaseRegistryClient, CallOutcome> {
        let provider = task_provider(&self.authorization, &self.key, grant, self.peer_policy)?;
        breg_client(self.base_url.clone(), Arc::new(provider), self.peer_policy)
            .map_err(|_| refused("credential-configuration"))
    }
}

async fn breg_record_read(
    client: &BaseRegistryClient,
    options: &BRegRecordOptions,
    request: &CallRequest,
    call_as: CallAs,
) -> CallOutcome {
    match request.operation {
        Operation::ReadRecord => {
            let Ok(input) = serde_json::from_value::<ReadRequest>(request.input.clone()) else {
                return refused("invalid-command");
            };
            if input.grant.is_some() {
                return refused("invalid-command");
            }
            read_record(client, options, &input, call_as).await
        }
        Operation::LookupRecord => {
            crate::record_read::lookup_record(client, options, &request.input, call_as).await
        }
        Operation::ReadInForce => {
            crate::read_in_force::read_in_force(client, options, &request.input, call_as).await
        }
        _ => refused("operation-unbound"),
    }
}

async fn read_record(
    client: &BaseRegistryClient,
    options: &BRegRecordOptions,
    input: &ReadRequest,
    call_as: CallAs,
) -> CallOutcome {
    match client
        .get_record(&input.collection, &input.record_id, options)
        .await
    {
        Ok(answer) => match serde_json::to_value(answer.value) {
            Ok(value) => CallOutcome::Success(value),
            Err(_) => refused("invalid-response"),
        },
        Err(error) => read_failure(error, call_as),
    }
}

async fn read_record_v2(
    client: &BaseRegistryClient,
    options: &BRegRecordOptions,
    input: &ReadRequest,
) -> CallOutcome {
    match client
        .get_record(&input.collection, &input.record_id, options)
        .await
    {
        Ok(answer) => crate::record_read::with_provenance(answer),
        Err(error) => read_failure(error, CallAs::Service),
    }
}

/// How a failed BReg read reaches a step. A refused or missing read is a
/// failure; it is never mistaken for an empty answer.
pub(crate) fn read_failure(error: BaseRegistryClientError, call_as: CallAs) -> CallOutcome {
    crate::breg_action::failure(error, false, call_as)
}

impl HttpAdapters {
    /// Everything before the write of a command: the look-up of an outside
    /// address, the sign-in and the comparison with the register.
    async fn ready_command<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        let connection = self.connections.get(&request.connection);
        if matches!(
            request.operation,
            Operation::InvokeBregAction
                | Operation::StartProposal
                | Operation::SubmitProposal
                | Operation::CancelProposal
        ) {
            let (
                Some(Connection::Breg {
                    client,
                    tokens,
                    profile,
                    ..
                }),
                Some(prepared),
            ) = (connection, prepared)
            else {
                return Err(refused("operation-unbound"));
            };
            let stated = match caller {
                AttemptCaller::Service => None,
                AttemptCaller::Party { .. } if pinned_breg_mutation(request) => {
                    Some(stated_breg_client(client, caller)?)
                }
                AttemptCaller::Party { .. } => return Err(refused("operation-unbound")),
            };
            let ready = if request.operation == Operation::CancelProposal {
                crate::breg_proposal::ready_cancel(client, profile, request, prepared, stated).await
            } else {
                crate::breg_action::ready(client, profile, request, prepared, stated).await
            }?;
            let token = tokens
                .bearer_token()
                .await
                .map_err(|error| token_failure(&error))?;
            return Ok(ready.signed_in_as(token.caller_digest()));
        }
        if matches!(caller, AttemptCaller::Party { .. }) {
            return Err(refused("operation-unbound"));
        }
        if prepared.is_some() {
            return Err(refused("invalid-command"));
        }
        match (connection, request.operation) {
            (Some(Connection::External(connection)), Operation::ExternalCommand)
            | (Some(Connection::ServiceFunction(connection)), Operation::InvokeServiceFunction) => {
                connection
                    .ready_command(
                        request.operation,
                        &request.input,
                        command_key(request)?,
                        final_attempt,
                        None,
                        None,
                    )
                    .await
            }
            (Some(Connection::Scheduling(connection)), operation)
                if operation.product() == "scheduling" =>
            {
                ready_scheduling(connection, request, peer_policy(self.config.posture())).await
            }
            (Some(Connection::Casework(connection)), operation)
                if operation.product() == "casework" =>
            {
                connection.ready(request).await
            }
            (Some(Connection::Messaging { client, tokens }), Operation::SubmitMessage) => {
                ready_message(client, tokens, request).await
            }
            (Some(Connection::Payments(connection)), operation)
                if operation.product() == "payments" =>
            {
                ready_payment(connection, request).await
            }
            _ => Err(refused("operation-unbound")),
        }
    }

    async fn read_or_evaluate(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'_>,
    ) -> CallOutcome {
        if matches!(caller, AttemptCaller::Party { .. }) {
            return self.read_for_party(request, prepared, caller).await;
        }
        let call_as = CallAs::Service;
        if request.operation == Operation::EvaluateDecision {
            return match (self.connections.get(&request.connection), prepared) {
                (Some(Connection::Decision(connection)), Some(bytes))
                    if request.idempotency_key.is_none() =>
                {
                    connection.call_prepared(&request.input, bytes).await
                }
                _ => refused("operation-unbound"),
            };
        }
        if prepared.is_some() {
            return refused("invalid-command");
        }
        match (self.connections.get(&request.connection), request.operation) {
            (Some(Connection::External(connection)), Operation::ExternalGet) => {
                connection.get(&request.input, final_attempt).await
            }
            (
                Some(Connection::Breg {
                    client, options, ..
                }),
                Operation::ReadRecord | Operation::LookupRecord | Operation::ReadInForce,
            ) => breg_record_read(client, options, request, call_as).await,
            (
                Some(Connection::Breg {
                    client, options, ..
                }),
                Operation::ReadRecordV2,
            ) => {
                let input: ReadRequest = match serde_json::from_value(request.input.clone()) {
                    Ok(input) => input,
                    Err(_) => return refused("invalid-command"),
                };
                if input.grant.is_some() {
                    return refused("invalid-command");
                }
                read_record_v2(client, options, &input).await
            }
            (
                Some(Connection::Breg {
                    client, profile, ..
                }),
                Operation::ReadProposal,
            ) => crate::breg_proposal::read(client, profile, request, call_as).await,
            (Some(Connection::BregTask(connection)), Operation::ReadRecord) => {
                let input: ReadRequest = match serde_json::from_value(request.input.clone()) {
                    Ok(input) => input,
                    Err(_) => return refused("invalid-command"),
                };
                let Some(grant) = &input.grant else {
                    return refused("invalid-command");
                };
                let client = match connection.client(grant) {
                    Ok(client) => client,
                    Err(outcome) => return outcome,
                };
                read_record(&client, &connection.options, &input, CallAs::Service).await
            }
            (Some(Connection::BregTask(connection)), Operation::ReadRecordV2) => {
                let input: ReadRequest = match serde_json::from_value(request.input.clone()) {
                    Ok(input) => input,
                    Err(_) => return refused("invalid-command"),
                };
                let Some(grant) = &input.grant else {
                    return refused("invalid-command");
                };
                let client = match connection.client(grant) {
                    Ok(client) => client,
                    Err(outcome) => return outcome,
                };
                read_record_v2(&client, &connection.options, &input).await
            }
            (Some(Connection::Scheduling(connection)), operation)
                if operation.product() == "scheduling" =>
            {
                scheduling_read(
                    &connection.client,
                    &connection.authorization,
                    &connection.key,
                    connection.standing.as_deref(),
                    request,
                    peer_policy(self.config.posture()),
                )
                .await
            }
            (Some(Connection::Payments(connection)), operation)
                if operation.product() == "payments" =>
            {
                payment_read(connection, request).await
            }
            _ => refused("operation-unbound"),
        }
    }

    async fn read_for_party(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        caller: AttemptCaller<'_>,
    ) -> CallOutcome {
        let Some(Connection::Breg {
            client,
            options,
            profile,
            ..
        }) = self.connections.get(&request.connection)
        else {
            return refused("operation-unbound");
        };
        match (request.operation, prepared) {
            (Operation::ReadProposal, None) if request.operation_contract.is_some() => {
                match stated_breg_client(client, caller) {
                    Ok(stated) => {
                        crate::breg_proposal::read(&stated, profile, request, CallAs::Party).await
                    }
                    Err(outcome) => outcome,
                }
            }
            (Operation::ReadRecord | Operation::LookupRecord | Operation::ReadInForce, _) => {
                if prepared.is_some() {
                    return refused("invalid-command");
                }
                match stated_breg_client(client, caller) {
                    Ok(stated) => breg_record_read(&stated, options, request, CallAs::Party).await,
                    Err(outcome) => outcome,
                }
            }
            _ => refused("operation-unbound"),
        }
    }
}

#[async_trait]
impl AdapterSet for HttpAdapters {
    async fn reviewed_action_receipt(
        &self,
        request: &CallRequest,
        prepared: &[u8],
    ) -> ReconciliationOutcome {
        let Some(Connection::Breg {
            client, profile, ..
        }) = self.connections.get(&request.connection)
        else {
            return unresolved("operation-unbound");
        };
        crate::breg_action::receipt(client, profile, request, prepared).await
    }

    fn late_decision_grant(
        &self,
        workflow: &str,
        policy: &str,
        profile: &str,
        revision: &str,
    ) -> Option<String> {
        self.config
            .late_decision_grant(workflow, policy, profile, revision)
    }

    async fn prepare_reviewed_action(
        &self,
        request: &CallRequest,
        target: &str,
        record_type: &str,
    ) -> std::result::Result<Option<Vec<u8>>, CallOutcome> {
        let Some(Connection::Breg {
            client, profile, ..
        }) = self.connections.get(&request.connection)
        else {
            return Err(refused("operation-unbound"));
        };
        crate::breg_action::prepare_action(
            client,
            profile,
            request,
            None,
            Some((target, record_type)),
        )
        .await
        .map(Some)
    }

    fn evidence(&self, name: &str) -> Option<&crate::evidence::EvidenceConnection> {
        match self.connections.get(name) {
            Some(Connection::Evidence(connection)) => Some(connection),
            _ => None,
        }
    }

    async fn collection_checkout(
        &self,
        connection: &str,
        accepted: &CollectionAccepted,
        origin: &Url,
        trace: Option<&registry_platform_httpsec::TraceContext>,
    ) -> Result<registry_payment_client::CollectionCheckout> {
        let unavailable =
            || CoordinatorError::new("status-unavailable", "payment checkout is unavailable");
        let Some(Connection::Payments(payment)) = self.connections.get(connection) else {
            return Err(unavailable());
        };
        let token = payment_token(payment).await.map_err(|_| unavailable())?;
        let bill = RequestCollection {
            bill_id: accepted.bill_id,
            bill_version: accepted.bill_version,
        };
        payment
            .client
            .with_trace_context(trace)
            .collection_checkout(&token, accepted.collection_id, &bill, origin)
            .await
            .map(|response| response.value)
            .map_err(|_| unavailable())
    }

    fn binding_digest(&self) -> &str {
        &self.digest
    }

    fn binding_digest_for(&self, workflow: &crate::definition::Workflow) -> String {
        self.config
            .binding_digest_for(workflow)
            .unwrap_or_else(|_| "invalid-workflow-binding".into())
    }

    fn binding_digest_of(&self, connections: &BTreeMap<String, String>) -> String {
        self.config
            .binding_digest_of(connections)
            .unwrap_or_else(|_| "invalid-workflow-binding".into())
    }

    async fn prepare(
        &self,
        request: &CallRequest,
    ) -> std::result::Result<Option<Vec<u8>>, CallOutcome> {
        let call_as = CallAs::Service;
        if request.operation == Operation::EvaluateDecision {
            return match self.connections.get(&request.connection) {
                Some(Connection::Decision(connection)) if request.idempotency_key.is_none() => {
                    connection.prepare(&request.input).map(Some)
                }
                _ => Err(refused("operation-unbound")),
            };
        }
        if matches!(
            request.operation,
            Operation::InvokeBregAction
                | Operation::StartProposal
                | Operation::SubmitProposal
                | Operation::CancelProposal
        ) {
            return match self.connections.get(&request.connection) {
                Some(Connection::Breg {
                    client, profile, ..
                }) if request.operation == Operation::CancelProposal => {
                    crate::breg_proposal::prepare_cancel(client, profile, request, call_as)
                        .await
                        .map(Some)
                }
                Some(Connection::Breg {
                    client, profile, ..
                }) => crate::breg_action::prepare(client, profile, request)
                    .await
                    .map(Some),
                _ => Err(refused("operation-unbound")),
            };
        }
        Ok(None)
    }

    async fn prepare_as(
        &self,
        request: &CallRequest,
        caller: AttemptCaller<'_>,
    ) -> std::result::Result<Option<Vec<u8>>, CallOutcome> {
        if matches!(caller, AttemptCaller::Service) {
            return self.prepare(request).await;
        }
        match self.connections.get(&request.connection) {
            Some(Connection::Breg {
                client, profile, ..
            }) if pinned_breg_mutation(request) => {
                let stated = stated_breg_client(client, caller)?;
                if request.operation == Operation::CancelProposal {
                    crate::breg_proposal::prepare_cancel(&stated, profile, request, CallAs::Party)
                        .await
                } else {
                    crate::breg_action::prepare_as(client, profile, request, Some(&stated)).await
                }
                .map(Some)
            }
            _ => Err(refused("operation-unbound")),
        }
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.call_attempt(request, None, false).await
    }

    async fn call_prepared(&self, request: &CallRequest, prepared: Option<&[u8]>) -> CallOutcome {
        self.call_attempt(request, prepared, false).await
    }

    async fn call_attempt_as(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'_>,
    ) -> CallOutcome {
        match self
            .ready_call(request, prepared, final_attempt, caller)
            .await
        {
            Ok(call) => call.go().await,
            Err(outcome) => outcome,
        }
    }

    async fn call_attempt(
        &self,
        request: &CallRequest,
        prepared: Option<&[u8]>,
        final_attempt: bool,
    ) -> CallOutcome {
        self.call_attempt_as(request, prepared, final_attempt, AttemptCaller::Service)
            .await
    }

    /// A read sends nothing that could be in doubt, so all of it is the call.
    /// An evaluation looks up its address and reads its secret inside its call too.
    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        if request.operation.is_mutating() {
            self.ready_command(request, prepared, final_attempt, caller)
                .await
        } else {
            Ok(ReadyCall::new(
                request.operation,
                Duration::ZERO,
                self.read_or_evaluate(request, prepared, final_attempt, caller),
            ))
        }
    }

    async fn read_function_receipt(
        &self,
        request: &CallRequest,
        attempt: &crate::protocol::FunctionAttempt<'_>,
        receipt: &[(&str, &str)],
    ) -> CallOutcome {
        let (Some(Connection::ServiceFunction(connection)), Operation::InvokeServiceFunction) =
            (self.connections.get(&request.connection), request.operation)
        else {
            return refused("operation-unbound");
        };
        connection.function_receipt(receipt, attempt).await
    }

    async fn call_function_attempt(
        &self,
        request: &CallRequest,
        attempt: &crate::protocol::FunctionAttempt<'_>,
        final_attempt: bool,
    ) -> CallOutcome {
        match self.ready_function(request, attempt, final_attempt).await {
            Ok(call) => call.go().await,
            Err(outcome) => outcome,
        }
    }

    async fn ready_function<'a>(
        &'a self,
        request: &'a CallRequest,
        attempt: &'a crate::protocol::FunctionAttempt<'a>,
        final_attempt: bool,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        let (Some(Connection::ServiceFunction(connection)), Operation::InvokeServiceFunction) =
            (self.connections.get(&request.connection), request.operation)
        else {
            return Err(refused("operation-unbound"));
        };
        connection
            .ready_command(
                request.operation,
                &request.input,
                command_key(request)?,
                final_attempt,
                Some(attempt),
                None,
            )
            .await
    }

    async fn ready_kept<'a>(
        &'a self,
        request: &'a CallRequest,
        declared: &'a Arc<serde_json::Value>,
        attempt: Option<&'a crate::protocol::FunctionAttempt<'a>>,
        final_attempt: bool,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        match (self.connections.get(&request.connection), request.operation) {
            (Some(Connection::External(connection)), Operation::ExternalGet) => Ok(ReadyCall::new(
                request.operation,
                Duration::ZERO,
                connection.get_kept(&request.input, final_attempt, Some(declared)),
            )),
            (Some(Connection::External(connection)), Operation::ExternalCommand)
            | (Some(Connection::ServiceFunction(connection)), Operation::InvokeServiceFunction) => {
                connection
                    .ready_command(
                        request.operation,
                        &request.input,
                        command_key(request)?,
                        final_attempt,
                        attempt,
                        Some(declared),
                    )
                    .await
            }
            _ => Err(refused("operation-unbound")),
        }
    }

    async fn observe_completion(
        &self,
        request: &CallRequest,
        accepted: &serde_json::Value,
        completion: &crate::definition::CompletionDefinition,
    ) -> CompletionObservation {
        self.observe_completion_as(request, accepted, completion, AttemptCaller::Service)
            .await
    }

    async fn observe_completion_as(
        &self,
        request: &CallRequest,
        accepted: &serde_json::Value,
        completion: &crate::definition::CompletionDefinition,
        caller: AttemptCaller<'_>,
    ) -> CompletionObservation {
        use crate::definition::CompletionKind;
        let connection = self.connections.get(&request.connection);
        match (caller, &completion.kind, connection) {
            (
                AttemptCaller::Service,
                CompletionKind::CaseworkResult {},
                Some(Connection::Casework(connection)),
            ) if request.operation == Operation::SubmitReviewRequest => {
                connection.read_result(accepted).await
            }
            (
                caller,
                CompletionKind::BregProposal {},
                Some(Connection::Breg {
                    client, profile, ..
                }),
            ) if request.operation.follows_proposal() => {
                let stated;
                let (client, call_as) = match caller {
                    AttemptCaller::Service => (client.as_ref(), CallAs::Service),
                    AttemptCaller::Party { .. } => {
                        stated = match stated_breg_client(client, caller) {
                            Ok(client) => client,
                            Err(outcome) => return CompletionObservation::from_failure(outcome),
                        };
                        (&stated, CallAs::Party)
                    }
                };
                crate::breg_proposal::observe(client, profile, request, accepted, call_as).await
            }
            (
                AttemptCaller::Service,
                CompletionKind::PaymentCollection {},
                Some(Connection::Payments(connection)),
            ) if request.operation.follows_collection() => {
                payment_observe(connection, request, accepted).await
            }
            (
                AttemptCaller::Service,
                CompletionKind::PaymentDisbursement {},
                Some(Connection::Payments(connection)),
            ) if request.operation.follows_disbursement() => {
                payment_disbursement_observe(connection, request, accepted).await
            }
            _ => CompletionObservation::Hold {
                code: "operation-unbound".into(),
            },
        }
    }

    fn observation_interval(
        &self,
        connection: &str,
        completion: &crate::definition::CompletionDefinition,
    ) -> u32 {
        let seconds = match &completion.kind {
            crate::definition::CompletionKind::BoundedPoll {
                interval_seconds, ..
            } => *interval_seconds,
            _ => match self.connections.get(connection) {
                Some(Connection::Casework(connection)) => connection.result_check_seconds(),
                Some(Connection::Breg { .. }) => self.config.connections.get(connection).map_or(
                    crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
                    crate::runtime::ConnectionConfig::result_check_seconds,
                ),
                Some(Connection::Payments(connection)) => connection.result_check_seconds,
                _ => crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
            },
        };
        seconds.max(self.config.minimum_observation_interval_seconds.get())
    }

    fn minimum_observation_interval(
        &self,
        connection: &str,
        completion: &crate::definition::CompletionDefinition,
    ) -> u32 {
        if matches!(
            completion.kind,
            crate::definition::CompletionKind::CaseworkResult {}
                | crate::definition::CompletionKind::BregProposal {}
                | crate::definition::CompletionKind::PaymentCollection {}
                | crate::definition::CompletionKind::PaymentDisbursement {}
        ) {
            self.config.minimum_observation_interval_seconds.get()
        } else {
            self.observation_interval(connection, completion)
        }
    }

    fn event_keys(
        &self,
        workflow: &str,
        trigger: &str,
    ) -> Option<&registry_platform_crypto::delivery_signature::DeliveryKeys> {
        use registry_platform_yaml::LocalId;
        let path = (LocalId::new(workflow).ok()?, LocalId::new(trigger).ok()?);
        self.event_keys.get(&path).map(|ingress| &ingress.keys)
    }

    fn review_completion(
        &self,
        recipient: &str,
    ) -> Option<(
        &str,
        &registry_platform_crypto::delivery_signature::DeliveryKeys,
    )> {
        self.connections.iter().find_map(|(name, connection)| {
            let Connection::Casework(connection) = connection else {
                return None;
            };
            let sender = connection.completion()?;
            (sender.recipient == recipient).then_some((name.as_str(), &sender.ingress.keys))
        })
    }

    async fn reconcile(
        &self,
        request: &CallRequest,
        _accepted: Option<&serde_json::Value>,
    ) -> ReconciliationOutcome {
        let Some(idempotency_key) = request
            .idempotency_key
            .as_deref()
            .filter(|key| valid_key(key))
        else {
            return unresolved("invalid-command");
        };
        match (self.connections.get(&request.connection), request.operation) {
            (Some(Connection::Messaging { client, tokens }), Operation::SubmitMessage) => {
                let input: SubmitMessageRequest =
                    match serde_json::from_value(request.input.clone()) {
                        Ok(input) => input,
                        Err(_) => return unresolved("invalid-command"),
                    };
                let token = match tokens.bearer_token().await {
                    Ok(token) => token,
                    Err(_) => return unresolved("observation-unavailable"),
                };
                match client
                    .message_receipt(&token, idempotency_key, &input)
                    .await
                {
                    Ok(answer) => match serde_json::to_value(answer.value) {
                        Ok(value) => ReconciliationOutcome::Confirmed(value),
                        Err(_) => unresolved("invalid-observation"),
                    },
                    Err(MessagingClientError::Problem {
                        code: ProblemCode::IdempotencyExpired | ProblemCode::ReceiptUnresolved,
                        ..
                    }) => unresolved("receipt-unresolved"),
                    Err(MessagingClientError::Transport { kind }) => lookup_broken(kind),
                    Err(
                        MessagingClientError::Problem { status, .. }
                        | MessagingClientError::Protocol { status, .. },
                    ) => lookup_refused(status),
                    Err(_) => unresolved("observation-refused"),
                }
            }
            (Some(Connection::Payments(connection)), Operation::RequestCollection) => {
                let input: RequestCollection = match serde_json::from_value(request.input.clone()) {
                    Ok(input) => input,
                    Err(_) => return unresolved("invalid-command"),
                };
                let token = match connection.tokens.bearer_token().await {
                    Ok(token) => token,
                    Err(_) => return unresolved("observation-unavailable"),
                };
                match connection
                    .client
                    .collection_receipt(&token, idempotency_key, &input)
                    .await
                {
                    Ok(answer) => match serde_json::to_value(answer.value) {
                        Ok(value) => ReconciliationOutcome::Confirmed(value),
                        Err(_) => unresolved("invalid-observation"),
                    },
                    Err(error) => payment_receipt_failure(&error),
                }
            }
            (Some(Connection::Payments(connection)), Operation::RequestDisbursement) => {
                let input: RequestDisbursement = match serde_json::from_value(request.input.clone())
                {
                    Ok(input) => input,
                    Err(_) => return unresolved("invalid-command"),
                };
                let token = match connection.tokens.bearer_token().await {
                    Ok(token) => token,
                    Err(_) => return unresolved("observation-unavailable"),
                };
                match connection
                    .client
                    .disbursement_receipt(&token, idempotency_key, &input)
                    .await
                {
                    Ok(answer) => match serde_json::to_value(answer.value) {
                        Ok(value) => ReconciliationOutcome::Confirmed(value),
                        Err(_) => unresolved("invalid-observation"),
                    },
                    Err(error) => payment_receipt_failure(&error),
                }
            }
            (
                Some(Connection::Scheduling(connection)),
                Operation::CreateAppointment | Operation::ConfirmHold,
            ) => {
                let SchedulingConnection {
                    client,
                    authorization,
                    observation,
                    ..
                } = connection.as_ref();
                let input: AppointmentRequest = match serde_json::from_value(request.input.clone())
                {
                    Ok(input) => input,
                    Err(_) => return unresolved("invalid-command"),
                };
                if authorization.task_authority.is_none()
                    || !valid_appointment_shape(request.operation, &input.appointment)
                {
                    return unresolved("invalid-command");
                }
                // This separately configured read identity can observe only its
                // original issuer/subject receipt. It is never used by dispatch.
                let Some(observation) = observation else {
                    return unresolved("observation-unbound");
                };
                let token = match observation.bearer_token().await {
                    Ok(token) => token,
                    Err(_) => return unresolved("observation-unavailable"),
                };
                match client
                    .appointment_receipt(
                        SchedulingAuth::new(&token),
                        idempotency_key,
                        &input.appointment,
                    )
                    .await
                {
                    Ok(answer) => match serde_json::to_value(answer.value) {
                        Ok(value) => ReconciliationOutcome::Confirmed(value),
                        Err(_) => unresolved("invalid-observation"),
                    },
                    Err(SchedulingClientError::Problem {
                        code:
                            SchedulingProblemCode::IdempotencyExpired
                            | SchedulingProblemCode::ReceiptUnresolved,
                        ..
                    }) => unresolved("receipt-unresolved"),
                    Err(SchedulingClientError::Transport { kind }) => lookup_broken(kind),
                    Err(
                        SchedulingClientError::Problem { status, .. }
                        | SchedulingClientError::Protocol { status, .. },
                    ) => lookup_refused(status),
                    Err(_) => unresolved("observation-refused"),
                }
            }
            _ => unresolved("operation-unbound"),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct SchedulingReadRequest {
    #[serde(default)]
    grant: Option<GrantReference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct AvailabilityRequest {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    offering: String,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 100)))]
    limit: u32,
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    resource: Option<String>,
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Option<registry_platform_yaml::BoundedU32<1, MAXIMUM_BOOKING_DURATION_MINUTES>>"
        )
    )]
    duration_minutes: Option<u32>,
    #[serde(default)]
    grant: Option<GrantReference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct AppointmentRequest {
    grant: GrantReference,
    appointment: CreateAppointmentRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct CapacityPreviewRequest {
    preview: AvailabilityPreviewRequest,
    #[serde(default)]
    grant: Option<GrantReference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct AppointmentReadRequest {
    #[cfg_attr(feature = "schema", schemars(with = "uuid::Uuid"))]
    appointment_id: String,
    #[serde(default)]
    grant: Option<GrantReference>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct HoldRequest {
    grant: GrantReference,
    admission: AdmissionRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ReleaseHoldRequest {
    grant: GrantReference,
    #[cfg_attr(feature = "schema", schemars(with = "uuid::Uuid"))]
    hold_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct RescheduleRequest {
    grant: GrantReference,
    #[cfg_attr(feature = "schema", schemars(with = "uuid::Uuid"))]
    appointment_id: String,
    reschedule: RescheduleAppointmentRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct CancellationRequest {
    grant: GrantReference,
    #[cfg_attr(feature = "schema", schemars(with = "uuid::Uuid"))]
    appointment_id: String,
    cancellation: CancelAppointmentRequest,
}

/// A message, signed in. The token goes with the call.
async fn ready_message<'a>(
    client: &'a MessagingClient,
    tokens: &PrivateKeyJwt,
    request: &'a CallRequest,
) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
    let key = command_key(request)?;
    let input: SubmitMessageRequest = command_input(request)?;
    if input.template.as_ref().is_some_and(|template| {
        !registry_messaging_core::valid_identifier(&template.id)
            || !registry_messaging_core::valid_template_version(&template.version)
    }) {
        return Err(refused("invalid-command"));
    }
    let token = tokens
        .bearer_token()
        .await
        .map_err(|error| token_failure(&error))?;
    let caller = token.caller_digest();
    Ok(product_call(request.operation, caller, async move {
        match client.submit(&token, key, &input).await {
            Ok(answer) => match serde_json::to_value(answer.value) {
                Ok(value) => CallOutcome::Success(value),
                Err(_) => CallOutcome::Uncertain {
                    code: "invalid-response".to_owned(),
                },
            },
            Err(MessagingClientError::Problem {
                code: ProblemCode::IdempotencyExpired,
                ..
            }) => CallOutcome::ReceiptExpired,
            Err(error) if error.is_outcome_unknown() => CallOutcome::Uncertain {
                code: "transport-uncertain".to_owned(),
            },
            Err(MessagingClientError::Transport { .. }) => retryable("transport-unavailable"),
            Err(MessagingClientError::Problem {
                status: 429,
                retry_after_seconds,
                ..
            }) => rate_limited(retry_after_seconds),
            Err(MessagingClientError::Problem {
                status: 401 | 403, ..
            }) => refused("product-forbidden"),
            Err(MessagingClientError::Problem {
                code: ProblemCode::TemplateNotFound | ProblemCode::TemplateLocaleUnavailable,
                ..
            }) => refused("product-not-found"),
            Err(MessagingClientError::InvalidRequest { .. }) => refused("invalid-command"),
            Err(_) => refused("product-refused"),
        }
    }))
}

async fn scheduling_token(
    auth: &AuthorizationConfig,
    key: &PrivateJwk,
    standing: Option<&PrivateKeyJwt>,
    grant: Option<&GrantReference>,
    peer_policy: PeerPolicy,
) -> std::result::Result<BearerToken, CallOutcome> {
    if auth.task_authority.is_some() {
        let grant = grant.ok_or_else(|| refused("invalid-command"))?;
        task_provider(auth, key, grant, peer_policy)?
            .bearer_token()
            .await
            .map_err(|error| token_failure(&error))
    } else {
        if grant.is_some() {
            return Err(refused("invalid-command"));
        }
        standing
            .ok_or_else(|| refused("credential-configuration"))?
            .bearer_token()
            .await
            .map_err(|error| token_failure(&error))
    }
}

fn scheduling_failure(error: SchedulingClientError, operation: Operation) -> CallOutcome {
    if operation.requires_key()
        && matches!(
            &error,
            SchedulingClientError::Problem {
                code: SchedulingProblemCode::IdempotencyExpired,
                ..
            }
        )
    {
        return CallOutcome::ReceiptExpired;
    }
    if operation.has_dispatch_risk() && error.is_outcome_unknown() {
        return CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        };
    }
    match error {
        SchedulingClientError::Transport { .. } => retryable("transport-unavailable"),
        SchedulingClientError::Problem { status: 429, .. }
        | SchedulingClientError::Protocol { status: 429, .. } => retryable("rate-limited"),
        SchedulingClientError::Problem {
            status: 401 | 403, ..
        } => refused("product-forbidden"),
        SchedulingClientError::Problem { status: 404, .. } => refused("product-not-found"),
        SchedulingClientError::Problem {
            status: 408 | 500..=599,
            ..
        }
        | SchedulingClientError::Protocol {
            status: 408 | 500..=599,
            ..
        } => retryable("transport-unavailable"),
        SchedulingClientError::InvalidRequest { .. } => refused("invalid-command"),
        SchedulingClientError::Protocol { .. } | SchedulingClientError::DevelopmentPeer => {
            refused("invalid-response")
        }
        _ => refused("product-refused"),
    }
}

fn scheduling_success<T: serde::Serialize>(value: T, operation: Operation) -> CallOutcome {
    match serde_json::to_value(value) {
        Ok(value) => CallOutcome::Success(value),
        Err(_) if operation.has_dispatch_risk() => CallOutcome::Uncertain {
            code: "invalid-response".into(),
        },
        Err(_) => refused("invalid-response"),
    }
}

async fn scheduling_read(
    client: &SchedulingClient,
    auth: &AuthorizationConfig,
    key: &PrivateJwk,
    standing: Option<&PrivateKeyJwt>,
    request: &CallRequest,
    peer_policy: PeerPolicy,
) -> CallOutcome {
    match request.operation {
        Operation::ReadScheduling => {
            let input: SchedulingReadRequest = match serde_json::from_value(request.input.clone()) {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            let token = match scheduling_token(
                auth,
                key,
                standing,
                input.grant.as_ref(),
                peer_policy,
            )
            .await
            {
                Ok(token) => token,
                Err(outcome) => return outcome,
            };
            match client.get_scheduling(SchedulingAuth::new(&token)).await {
                Ok(answer) => scheduling_success(answer.value, request.operation),
                Err(error) => scheduling_failure(error, request.operation),
            }
        }
        Operation::PreviewAvailability => {
            let input: CapacityPreviewRequest = match serde_json::from_value(request.input.clone())
            {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            let token = match scheduling_token(
                auth,
                key,
                standing,
                input.grant.as_ref(),
                peer_policy,
            )
            .await
            {
                Ok(token) => token,
                Err(outcome) => return outcome,
            };
            match client
                .preview_availability(SchedulingAuth::new(&token), &input.preview)
                .await
            {
                Ok(answer) => scheduling_success(answer.value, request.operation),
                Err(error) => scheduling_failure(error, request.operation),
            }
        }
        Operation::ReadAvailability => {
            let input: AvailabilityRequest = match serde_json::from_value(request.input.clone()) {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            // The finite workflow receives one bounded interval and one page.
            if input.start >= input.end
                || input.end - input.start > chrono::Duration::days(31)
                || !(1..=100).contains(&input.limit)
                || input.duration_minutes.is_some_and(|minutes| {
                    !(1..=MAXIMUM_BOOKING_DURATION_MINUTES).contains(&minutes)
                })
            {
                return refused("invalid-command");
            }
            let token = match scheduling_token(
                auth,
                key,
                standing,
                input.grant.as_ref(),
                peer_policy,
            )
            .await
            {
                Ok(token) => token,
                Err(outcome) => return outcome,
            };
            let selection = AvailabilitySelection {
                resource: input.resource,
                duration_minutes: input.duration_minutes,
            };
            match client
                .availability_with_selection(
                    SchedulingAuth::new(&token),
                    &input.offering,
                    Some(input.start),
                    Some(input.end),
                    None,
                    Some(input.limit),
                    &selection,
                )
                .await
            {
                Ok(answer) => scheduling_success(answer.value, request.operation),
                Err(error) => scheduling_failure(error, request.operation),
            }
        }
        Operation::ReadAppointment => {
            let input: AppointmentReadRequest = match serde_json::from_value(request.input.clone())
            {
                Ok(input) => input,
                Err(_) => return refused("invalid-command"),
            };
            let token = match scheduling_token(
                auth,
                key,
                standing,
                input.grant.as_ref(),
                peer_policy,
            )
            .await
            {
                Ok(token) => token,
                Err(outcome) => return outcome,
            };
            match client
                .get_appointment(SchedulingAuth::new(&token), &input.appointment_id)
                .await
            {
                Ok(answer) => scheduling_success(answer.value, request.operation),
                Err(error) => scheduling_failure(error, request.operation),
            }
        }
        _ => refused("operation-unbound"),
    }
}

/// A Scheduling command under the task grant of its input. The token goes with
/// the call, so one attempt exchanges its grant once.
async fn ready_scheduling<'a>(
    connection: &'a SchedulingConnection,
    request: &'a CallRequest,
    peer_policy: PeerPolicy,
) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
    let operation = request.operation;
    let client = &connection.client;
    Ok(match operation {
        Operation::CreateHold => {
            let key = command_key(request)?;
            let input: HoldRequest = command_input(request)?;
            let token = grant_token(connection, &input.grant, peer_policy).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .create_hold(SchedulingAuth::new(&token), key, &input.admission)
                    .await
                {
                    Ok(answer) => scheduling_success(answer.value, operation),
                    Err(error) => scheduling_failure(error, operation),
                }
            })
        }
        Operation::ReleaseHold => {
            if request.idempotency_key.is_some() {
                return Err(refused("invalid-command"));
            }
            let input: ReleaseHoldRequest = command_input(request)?;
            let token = grant_token(connection, &input.grant, peer_policy).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .release_hold(SchedulingAuth::new(&token), &input.hold_id)
                    .await
                {
                    Ok(answer) => {
                        let _: () = answer.value;
                        scheduling_success((), operation)
                    }
                    Err(error) => scheduling_failure(error, operation),
                }
            })
        }
        Operation::CreateAppointment | Operation::ConfirmHold => {
            let key = command_key(request)?;
            let input: AppointmentRequest = command_input(request)?;
            if !valid_appointment_shape(operation, &input.appointment) {
                return Err(refused("invalid-command"));
            }
            let token = grant_token(connection, &input.grant, peer_policy).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .create_appointment(SchedulingAuth::new(&token), key, &input.appointment)
                    .await
                {
                    Ok(answer) => scheduling_success(answer.value, operation),
                    Err(error) => scheduling_failure(error, operation),
                }
            })
        }
        Operation::RescheduleAppointment => {
            let key = command_key(request)?;
            let input: RescheduleRequest = command_input(request)?;
            let token = grant_token(connection, &input.grant, peer_policy).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .reschedule_appointment(
                        SchedulingAuth::new(&token),
                        &input.appointment_id,
                        key,
                        &input.reschedule,
                    )
                    .await
                {
                    Ok(answer) => scheduling_success(answer.value, operation),
                    Err(error) => scheduling_failure(error, operation),
                }
            })
        }
        Operation::CancelAppointment => {
            let key = command_key(request)?;
            let input: CancellationRequest = command_input(request)?;
            let token = grant_token(connection, &input.grant, peer_policy).await?;
            product_call(operation, token.caller_digest(), async move {
                match client
                    .cancel_appointment(
                        SchedulingAuth::new(&token),
                        &input.appointment_id,
                        key,
                        &input.cancellation,
                    )
                    .await
                {
                    Ok(answer) => scheduling_success(answer.value, operation),
                    Err(error) => scheduling_failure(error, operation),
                }
            })
        }
        _ => return Err(refused("operation-unbound")),
    })
}

async fn grant_token(
    connection: &SchedulingConnection,
    grant: &GrantReference,
    peer_policy: PeerPolicy,
) -> std::result::Result<BearerToken, CallOutcome> {
    let auth = &connection.authorization;
    if auth.task_authority.is_none() {
        return Err(refused("invalid-command"));
    }
    scheduling_token(auth, &connection.key, None, Some(grant), peer_policy).await
}

fn valid_appointment_shape(operation: Operation, request: &CreateAppointmentRequest) -> bool {
    match operation {
        Operation::CreateAppointment => request.admission.is_some() && request.hold.is_none(),
        Operation::ConfirmHold => request.hold.is_some() && request.admission.is_none(),
        _ => false,
    }
}

pub(crate) fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

pub(crate) fn unresolved(code: &str) -> ReconciliationOutcome {
    ReconciliationOutcome::Unresolved { code: code.into() }
}

/// A receipt lookup that ended with this HTTP status. An outage or a rate limit
/// can pass. The same lookup gets any other refusal again.
fn lookup_refused(status: u16) -> ReconciliationOutcome {
    unresolved(match status {
        408 | 429 | 500..=599 => "observation-unavailable",
        _ => "observation-refused",
    })
}

/// A receipt lookup without a complete answer. A receipt above the size limit
/// is above it again.
fn lookup_broken(kind: TransportKind) -> ReconciliationOutcome {
    unresolved(match kind {
        TransportKind::ResponseTooLarge => "observation-refused",
        _ => "observation-unavailable",
    })
}

/// Recovery held and outcome unknown mean that the Adapter has the attempt and
/// may have sent it, so they stay apart from a receipt that it cannot match.
fn payment_receipt_failure(error: &PaymentClientError) -> ReconciliationOutcome {
    match error {
        PaymentClientError::Problem {
            code: PaymentProblemCode::ReceiptUnresolved | PaymentProblemCode::ReceiptExpired,
            ..
        } => unresolved("receipt-unresolved"),
        PaymentClientError::Problem {
            code: PaymentProblemCode::RecoveryHeld | PaymentProblemCode::OutcomeUnknown,
            ..
        } => unresolved("outcome-unknown"),
        PaymentClientError::Transport { kind } => lookup_broken(*kind),
        PaymentClientError::Problem { status, .. }
        | PaymentClientError::Protocol { status, .. } => lookup_refused(*status),
        _ => unresolved("observation-refused"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::AttemptCaller;
    use registry_platform_httputil::client::StaticToken;
    use serde_json::json;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn runtime_config() -> RuntimeConfig {
        RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(
                include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml"),
                |_| None,
            )
            .unwrap()
            .config
    }

    fn breg_adapters(config: RuntimeConfig, client: BaseRegistryClient) -> HttpAdapters {
        HttpAdapters {
            config,
            connections: BTreeMap::from([(
                "applications".into(),
                Connection::Breg {
                    client: Box::new(client),
                    tokens: Arc::new(StaticToken::new("fixture-service").unwrap()),
                    options: BRegRecordOptions::default(),
                    profile: "reader".into(),
                },
            )]),
            digest: String::new(),
            event_keys: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn http_adapter_never_downgrades_a_party_attempt_to_service() {
        let config = runtime_config();
        let client = BaseRegistryClient::new(BaseRegistryClientConfig::new(
            "https://breg.example.org".parse().unwrap(),
            peer_policy(config.posture()),
        ))
        .unwrap();
        let adapters = breg_adapters(config, client);
        // A service call reaches input validation, which stops before any I/O.
        let request = CallRequest {
            connection: "applications".into(),
            operation: Operation::InvokeBregAction,
            input: serde_json::Value::Null,
            idempotency_key: Some("fixture-key".into()),
            operation_contract: None,
        };
        let party = AttemptCaller::Party {
            party: Uuid::from_u128(1),
            subject: "verified-subject",
            run_id: Uuid::from_u128(2),
            step: "file-change",
            number: 1,
        };
        for (caller, expected) in [
            (AttemptCaller::Service, "invalid-command"),
            (party, "operation-unbound"),
        ] {
            assert!(matches!(
                adapters.prepare_as(&request, caller).await,
                Err(CallOutcome::Refused { code }) if code == expected
            ));
            assert!(matches!(
                adapters.call_attempt_as(&request, Some(&[]), false, caller).await,
                CallOutcome::Refused { code } if code == expected
            ));
        }
    }

    const PARTY_HEADERS: [&str; 5] = [
        "registry-acting-for",
        "registry-acting-for-actor",
        "registry-run-id",
        "registry-run-step",
        "registry-run-attempt",
    ];

    fn assert_party_headers(request: &wiremock::Request, expected: Option<[&str; 5]>) {
        for (index, name) in PARTY_HEADERS.into_iter().enumerate() {
            let values = request
                .headers
                .get_all(name)
                .iter()
                .map(|value| value.as_bytes());
            assert!(
                values.eq(expected.map(|headers| headers[index].as_bytes())),
                "unexpected {name} on {}",
                request.url.path()
            );
        }
    }

    async fn record_attempts(callers: &[AttemptCaller<'_>]) -> Vec<wiremock::Request> {
        const RECORD: &str = "00000000-0000-4000-8000-0000000000a1";
        let server = MockServer::start().await;
        let config = runtime_config();
        let client = breg_client(
            server.uri().parse().unwrap(),
            Arc::new(StaticToken::new("fixture-service").unwrap()),
            peer_policy(config.posture()),
        )
        .unwrap();
        let adapters = breg_adapters(config, client);
        // A retryable answer lets the next lease repeat the same command.
        let unavailable = ResponseTemplate::new(503)
            .insert_header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .insert_header("cache-control", "no-store")
            .set_body_raw(
                json!({
                    "type": "https://id.registrystack.org/problems/registry-breg/service/unavailable",
                    "title": "Service Unavailable", "status": 503, "code": "service.unavailable",
                    "detail": registry_breg_client::BRegProblemCode::ServiceUnavailable.detail(),
                    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
                }).to_string(),
                "application/problem+json",
            );
        let mut refusals = Vec::new();
        let reads = [
            (
                Operation::ReadRecord,
                json!({"collection": "applications", "recordId": RECORD}),
                "GET",
                format!("/v1/records/applications/{RECORD}"),
            ),
            (
                Operation::LookupRecord,
                json!({"entity": "applications", "selector": "by-reference", "values": {"reference": "A1"}}),
                "POST",
                "/v1/records/applications:lookup".into(),
            ),
            (
                Operation::ReadInForce,
                json!({"entity": "assignments", "subject": {"district": "north"}, "date": "2026-06-05"}),
                "GET",
                "/v1/records/assignments:as-of".into(),
            ),
        ];
        let expected_count = reads.len() * callers.len();
        for (operation, input, verb, route) in reads {
            let _route = Mock::given(method(verb))
                .and(path(route))
                .respond_with(unavailable.clone())
                .mount_as_scoped(&server)
                .await;
            let request = CallRequest {
                connection: "applications".into(),
                operation,
                input,
                idempotency_key: None,
                operation_contract: None,
            };
            // Like the worker, dispatch these reads without preparation.
            for (index, &caller) in callers.iter().enumerate() {
                match adapters
                    .call_attempt_as(&request, None, false, caller)
                    .await
                {
                    CallOutcome::Retryable { code, .. } => {
                        assert_eq!(code, "transport-unavailable")
                    }
                    CallOutcome::Refused { code } => {
                        refusals.push((operation.as_str(), index + 1, code));
                    }
                    _ => panic!("expected retryable {operation:?}"),
                }
            }
        }
        assert!(refusals.is_empty(), "refused record attempts: {refusals:?}");
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), expected_count);
        received
    }

    #[tokio::test]
    async fn every_party_data_request_of_each_operation_carries_all_five_headers() {
        const PARTY: &str = "feabcdef-1234-4567-89ab-cdef1234abcd";
        const RUN: &str = "00000000-0000-4000-8000-0000000000b2";
        let leases = [1, 2].map(|number| AttemptCaller::Party {
            party: PARTY.parse().unwrap(),
            subject: "verified-subject",
            run_id: RUN.parse().unwrap(),
            step: "check-record",
            number,
        });
        let requests = record_attempts(&leases).await;
        for attempts in requests.chunks_exact(2) {
            for (request, number) in attempts.iter().zip(["1", "2"]) {
                assert_party_headers(
                    request,
                    Some([PARTY, "verified-subject", RUN, "check-record", number]),
                );
            }
        }
    }

    #[tokio::test]
    async fn a_request_never_carries_a_subset_of_the_five_headers() {
        for request in record_attempts(&[AttemptCaller::Service]).await {
            assert_party_headers(&request, None);
        }
    }

    #[test]
    fn only_a_typed_party_read_can_report_a_missing_mandate() {
        use crate::breg_action::tests::problem;
        use registry_breg_client::BRegProblemCode::ActingForNotHeld;

        assert!(matches!(
            read_failure(problem(403, ActingForNotHeld), CallAs::Party),
            CallOutcome::DeclaredRefusal(refusal)
                if refusal.refusal_code() == "mandate-not-held"
        ));
        for (error, call_as) in [
            (problem(403, ActingForNotHeld), CallAs::Service),
            (
                BaseRegistryClientError::GatewayAnswer { status: 403 },
                CallAs::Party,
            ),
            (
                BaseRegistryClientError::UnrecognizedProblem {
                    status: 403,
                    trace_id: registry_platform_httpsec::TraceId::parse(
                        "4bf92f3577b34da6a3ce929d0e0e4736",
                    )
                    .unwrap(),
                    code: Some("acting-for.not-held".into()),
                    problem_type: None,
                },
                CallAs::Party,
            ),
        ] {
            assert!(matches!(
                read_failure(error, call_as),
                CallOutcome::Refused { code } if code == "product-forbidden"
            ));
        }
    }

    #[test]
    fn a_development_breg_peer_is_an_invalid_response() {
        assert!(matches!(
            read_failure(BaseRegistryClientError::DevelopmentPeer, CallAs::Service),
            CallOutcome::Refused { code, .. } if code == "invalid-response"
        ));
    }

    #[test]
    fn reviewed_https_peers_allow_private_networks_and_metadata_and_cleartext_stay_denied() {
        let https: Url = "https://10.0.0.8/token".parse().unwrap();
        assert!(configured_endpoint_policy(&https)
            .validate_dns_pinned_for_immediate_fetch(&https)
            .is_ok());
        let metadata: Url = "https://169.254.169.254/token".parse().unwrap();
        assert!(configured_endpoint_policy(&metadata)
            .validate_dns_pinned_for_immediate_fetch(&metadata)
            .is_err());
        let cleartext: Url = "http://10.0.0.8/token".parse().unwrap();
        assert!(configured_endpoint_policy(&cleartext)
            .validate_dns_pinned_for_immediate_fetch(&cleartext)
            .is_err());
        for loopback in ["http://127.0.0.1:9999/token", "http://[::1]:9999/token"] {
            let loopback: Url = loopback.parse().unwrap();
            assert!(configured_endpoint_policy(&loopback)
                .validate_dns_pinned_for_immediate_fetch(&loopback)
                .is_ok());
        }
        for refused in [
            "https://[::ffff:169.254.169.254]/token",
            "https://169.254.1.1/token",
            "http://localhost:9999/token",
        ] {
            let refused: Url = refused.parse().unwrap();
            assert!(configured_endpoint_policy(&refused)
                .validate_dns_pinned_for_immediate_fetch(&refused)
                .is_err());
        }
    }
}
