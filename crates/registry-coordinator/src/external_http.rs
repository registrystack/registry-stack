// SPDX-License-Identifier: Apache-2.0
//! Configured, bounded external JSON reads, one configured external command,
//! and one bound service function. A read never sends a mutation. A command
//! sends one JSON object by POST to the operator's configured command path and
//! nowhere else; a service function call sends one to the function host's
//! route for the one function the connection binds.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use jsonschema::JSONSchema;
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httputil::{
    client::{RetryAfter, TokenProvider},
    read_bounded, BoundedReadError, FetchUrlError, ServiceBaseUrl,
};
use registry_platform_yaml::{
    BoundedU32, BoundedU64, ExternalId, ForeignValue, LocalId, UniqueList,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use url::Url;

use crate::{
    protocol::{CallOutcome, FunctionAttempt, Operation, ReadyCall},
    runtime::AuthorizationConfig,
    CoordinatorError, Result,
};
use registry_platform_config::{ExplicitClass, ExplicitProductionSetting, SecretReference, Stated};

// What a deployment may write for an external read, an external command or a
// service function, and what it gets when it writes nothing. The numbers of
// the same kind in `operations` are sealed in every pinned package and never
// move, so these are separate.
const DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 10_000;
const MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 120_000;
const DEFAULT_RESPONSE_BYTES: u64 = 65_536;
const MAXIMUM_RESPONSE_BYTES: u64 = 1_048_576;
/// What a receipt may have, and a reply to a schema whose check can be slow.
/// Neither follows the setting. A reply up to this size is parsed in its lane.
pub(crate) const SMALL_RESPONSE_BYTES: u64 = 65_536;

/// What an attempt has beside its call: five seconds to look up the destination
/// and sign in, and one second to mark the command as sent.
const TIME_BESIDE_CALL: Duration = Duration::from_secs(6);
/// The attempt of the longest call that a deployment may write.
pub(crate) const LONGEST_ATTEMPT: Duration =
    Duration::from_millis(MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS).saturating_add(TIME_BESIDE_CALL);

/// How long one attempt may last whose call may take `milliseconds`. The usual
/// attempt has room for a short call.
pub(crate) fn attempt_timeout(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
        .saturating_add(TIME_BESIDE_CALL)
        .max(crate::store::ATTEMPT_TIMEOUT)
}

/// The reviewed directory contract and environment-specific destination.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalHttpConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^[^\\s\\\\]+$")))]
    pub base_url: Url,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
    pub paths: UniqueList<ExternalId>,
    /// Omission permits no query parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
    pub query_parameters: Option<UniqueList<ExternalId>>,
    /// Omission makes the configured read public; it never inherits a caller token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = serde_json::json!({"required":["taskAuthority"]}))))]
    pub authorization: Option<AuthorizationConfig>,
    /// The one exact relative path that `external.command/v1` may POST to.
    /// Omission keeps the connection read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_path: Option<ExternalId>,
    /// Local JSON Schema for the complete {status, body} response.
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-foreign" = "json-schema-2020-12")))]
    pub response_schema: ForeignValue,
    #[serde(default = "default_timeout")]
    pub attempt_timeout_milliseconds: BoundedU64<1, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS>,
    #[serde(default = "default_response_bytes")]
    pub maximum_response_bytes: BoundedU64<1, MAXIMUM_RESPONSE_BYTES>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = crate::runtime::DEFAULT_OUTSIDE_CALLS)))]
    pub maximum_concurrent_calls: Option<crate::runtime::OutsideCalls>,
    /// What the service does with a command that it gets again under the same
    /// key. Omission means that nobody knows, and after a lost answer a person
    /// decides. It changes no command, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeated_command: Option<Stated<RepeatedCommand>>,
}

/// One service function, bound by the deployment to its function host and to a
/// credential for that host alone. `rstack dev` checks the name against the
/// service's `service.yaml`; an operator recipe binds a name it has checked.
/// The workflow names the function; it never supplies the destination or the
/// credential. The function host serves the function at `functions/<id>`
/// under the base URL.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceFunctionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^[^\\s\\\\]+$")))]
    pub base_url: Url,
    /// The one function this connection binds.
    pub function: LocalId,
    /// An OAuth client credential for the function host. Its client, key and
    /// resource must differ from every product, external and evaluation
    /// credential this runtime file declares. Exactly one of `authorization`
    /// and `hostKeyRef` is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = serde_json::json!({"required":["taskAuthority"]}))))]
    pub authorization: Option<AuthorizationConfig>,
    /// A static key only the function host accepts, sent as the bearer token.
    /// `rstack dev` generates one for each run; an operator recipe supplies
    /// its own. Exactly one of `authorization` and `hostKeyRef` is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_ref: Option<SecretReference>,
    /// Local JSON Schema for the complete {status, body} response.
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-foreign" = "json-schema-2020-12")))]
    pub response_schema: ForeignValue,
    #[serde(default = "default_timeout")]
    pub attempt_timeout_milliseconds: BoundedU64<1, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS>,
    #[serde(default = "default_response_bytes")]
    pub maximum_response_bytes: BoundedU64<1, MAXIMUM_RESPONSE_BYTES>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = crate::runtime::DEFAULT_OUTSIDE_CALLS)))]
    pub maximum_concurrent_calls: Option<crate::runtime::OutsideCalls>,
    /// What the service does with a command that it gets again under the same
    /// key. Omission means that nobody knows, and after a lost answer a person
    /// decides. It changes no command, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeated_command: Option<Stated<RepeatedCommand>>,
}

static REPEATED_COMMAND: ExplicitProductionSetting = ExplicitProductionSetting {
    code: "coordinator.posture.repeated-command",
    key: "repeatedCommand",
    summary: "Commands without a known result are sent to this service again, because the operator declares that it does the work once for each key",
};

/// What the operator declares about a service that gets the same command again.
/// Coordinator then sends a command without a known result again by itself.
///
/// Coordinator cannot check it. If it is wrong, an order, a letter or a payment
/// can happen twice, and nobody is told. Ask the provider first: Is the work done
/// only once for one `Idempotency-Key`, also while the first request is still
/// running? Also after a restart of the service, and whichever copy of it
/// answers? For how many hours at least is the key recognised? Does the header
/// reach the service through every gateway, and is nothing else sent out twice?
/// Never declare it for a connection that moves money: use a `payments` one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepeatedCommand {
    pub acknowledgement: RepeatAcknowledgement,
    /// How long the service recognises a key, counted from the first request.
    /// Coordinator uses nine tenths of it.
    pub key_recognized_hours: BoundedU32<1, 8_760>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RepeatAcknowledgement {
    /// The service does the work once for one key, also when the second
    /// request comes while the first one still runs.
    ServiceActsOncePerKeyAlsoWhileRunning,
}

impl ExplicitClass for RepeatedCommand {
    const SETTINGS: &'static [&'static ExplicitProductionSetting] = &[&REPEATED_COMMAND];

    fn explicit_setting(&self) -> Option<&'static ExplicitProductionSetting> {
        match self.acknowledgement {
            RepeatAcknowledgement::ServiceActsOncePerKeyAlsoWhileRunning => Some(&REPEATED_COMMAND),
        }
    }
}

impl ServiceFunctionConfig {
    /// The bounded HTTP transport for the one function route: its only path
    /// is the command path, and the credential is always present.
    pub(crate) fn transport(&self) -> ExternalHttpConfig {
        let route = ExternalId::new(format!("functions/{}", self.function.as_str()))
            .expect("a local identifier yields a bounded relative path");
        ExternalHttpConfig {
            base_url: self.base_url.clone(),
            paths: UniqueList::new(vec![route.clone()]).expect("one path is unique"),
            query_parameters: None,
            authorization: self.authorization.clone(),
            command_path: Some(route),
            response_schema: self.response_schema.clone(),
            attempt_timeout_milliseconds: self.attempt_timeout_milliseconds,
            maximum_response_bytes: self.maximum_response_bytes,
            maximum_concurrent_calls: self.maximum_concurrent_calls,
            repeated_command: self.repeated_command.clone(),
        }
    }

    pub fn findings(&self, prefix: &str) -> Vec<CoordinatorError> {
        let mut transport = self.transport();
        let task_authority = transport
            .authorization
            .as_mut()
            .and_then(|authorization| authorization.task_authority.take())
            .is_some();
        let mut errors = transport.findings(prefix);
        if task_authority {
            errors.push(
                CoordinatorError::new(
                    "coordinator.external-http.configuration",
                    "the service function credential was refused",
                )
                .at("runtime.yaml", format!("{prefix}.authorization.taskAuthority"))
                .suggest("Remove taskAuthority; a service function call runs under the function host credential alone and never under task authority."),
            );
        }
        errors
    }
}

fn endpoint<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Url, D::Error> {
    let written = registry_platform_yaml::Url::deserialize(d)?;
    if written.as_str().contains('\\') || written.as_str().chars().any(char::is_whitespace) {
        return Err(serde::de::Error::custom(
            "use an absolute service URL without whitespace or backslashes",
        ));
    }
    written.as_str().parse().map_err(serde::de::Error::custom)
}

fn default_timeout() -> BoundedU64<1, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS> {
    BoundedU64::new(DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS)
        .expect("the default is within the declared bound")
}

fn default_response_bytes() -> BoundedU64<1, MAXIMUM_RESPONSE_BYTES> {
    BoundedU64::new(DEFAULT_RESPONSE_BYTES).expect("the default is within the declared bound")
}

/// Count the limits of a connection in its identity only up to the numbers the
/// operation contract is sealed with. A lower limit is part of what a live run
/// started under. A higher one, or a higher default, is not, so raising it
/// strands no run. How many calls go out at once and what the service does with
/// a repeated command are no part of it at all.
pub(crate) fn cap_identity_limits(identity: &mut Value) {
    if let Some(members) = identity.as_object_mut() {
        members.remove("maximumConcurrentCalls");
        members.remove("repeatedCommand");
    }
    for (member, counted) in [
        (
            "attemptTimeoutMilliseconds",
            crate::operations::HTTP_REQUEST_TIMEOUT_MILLISECONDS,
        ),
        (
            "maximumResponseBytes",
            crate::operations::MAXIMUM_HTTP_RESPONSE_BYTES,
        ),
    ] {
        if identity[member]
            .as_u64()
            .is_some_and(|written| written > counted)
        {
            identity[member] = counted.into();
        }
    }
}

/// How long a command may look up its destination and sign in. Nothing is sent
/// in this time, so it does not count against the time of the call. This time,
/// the time of the mark and the time of the call must fit into one attempt.
/// Otherwise a slow sign-in would succeed again and again without a send. The
/// worker counts it from the start of the attempt.
pub(crate) const PREPARATION_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a command waits for its connection: half of its time, and at most
/// five seconds. A service that is switched off stays silent. Its connection
/// must fail before the call runs out of time, because only then it is certain
/// that nothing was sent.
fn connection_time(timeout: Duration) -> Duration {
    (timeout / 2).min(Duration::from_secs(5))
}

/// The longest `Retry-After` wait taken from a directory, the bound the
/// Messaging client applies. Dispatch still caps every wait at its maximum
/// backoff delay.
const MAXIMUM_RETRY_AFTER_SECONDS: u64 = 24 * 60 * 60;

impl ExternalHttpConfig {
    /// Offline contract and authorization identity validation. The runtime also
    /// checks secret-reference compatibility with its configured providers.
    pub fn validate(&self) -> Result<()> {
        self.findings("").into_iter().next().map_or(Ok(()), Err)
    }

    pub fn findings(&self, prefix: &str) -> Vec<CoordinatorError> {
        let mut errors = Vec::new();
        let mut refuse = |member: &str, repair: &str| {
            let field = if prefix.is_empty() {
                member.to_owned()
            } else {
                format!("{prefix}.{member}")
            };
            errors.push(
                CoordinatorError::new(
                    "coordinator.external-http.configuration",
                    "the configured external read contract was refused",
                )
                .at("runtime.yaml", field)
                .suggest(repair),
            );
        };
        let base = ServiceBaseUrl::new(self.base_url.clone());
        if base.is_err() || crate::outbound::select_endpoint(&self.base_url).is_none() {
            refuse("baseUrl", "Use HTTPS or explicit numeric loopback HTTP, without credentials, query, fragment or empty interior path segments.");
        }
        if self.paths.is_empty()
            || self.paths.len() > 16
            || self.paths.iter().any(|path| {
                path.as_str().contains('\\')
                    || base
                        .as_ref()
                        .is_ok_and(|base| base.join(path.as_str()).is_err())
            })
        {
            refuse("paths", "Declare between one and sixteen exact relative service paths without empty or dot segments, query, fragment or backslashes.");
        }
        if self.command_path.as_ref().is_some_and(|path| {
            path.as_str().contains('\\')
                || base
                    .as_ref()
                    .is_ok_and(|base| base.join(path.as_str()).is_err())
        }) {
            refuse("commandPath", "Declare one exact relative service path without empty or dot segments, query, fragment or backslashes, or omit commandPath to keep the connection read-only.");
        }
        if self.repeated_command.is_some() && self.command_path.is_none() {
            refuse(
                "repeatedCommand",
                "Remove repeatedCommand; without commandPath this connection sends no command.",
            );
        }
        if self
            .query_parameters
            .as_ref()
            .is_some_and(|parameters| parameters.is_empty() || parameters.len() > 16)
        {
            refuse("queryParameters", "Declare between one and sixteen bounded query names, or omit queryParameters to permit none.");
        }
        if self
            .authorization
            .as_ref()
            .is_some_and(|authorization| authorization.task_authority.is_some())
        {
            refuse(
                "authorization.taskAuthority",
                "Remove taskAuthority; external GET uses its separately configured read identity.",
            );
        }
        let compiled = crate::definition::compile_schema(&self.response_schema.0);
        if let Some(error) = compiled
            .as_ref()
            .err()
            .filter(|error| error.code == "coordinator.definition.circular-reference")
        {
            let fix = error.suggested_action.as_deref().unwrap_or_default();
            refuse("responseSchema", &format!("{fix} Here {}.", error.message));
        } else if compiled.is_err() {
            refuse("responseSchema", "Declare a local JSON Schema for {status, body}; external references and schema resource identifiers are unsupported.");
        } else if self.maximum_response_bytes.get() > SMALL_RESPONSE_BYTES
            && crate::kept::comes_back(&self.response_schema.0).is_some()
        {
            refuse("responseSchema", "Remove the $ref that leads back to itself, or set maximumResponseBytes to 65536 or less. The check of such a schema has no time limit, so it takes no larger response.");
        } else if self.maximum_response_bytes.get() > SMALL_RESPONSE_BYTES {
            if let Some((_, word)) = crate::kept::slow_word(&self.response_schema.0, false) {
                refuse("responseSchema", &format!("Remove {word}, or set maximumResponseBytes to 65536 or less. The check of a larger response could take very long and hold up the large responses of all outside services."));
            }
        }
        if let Some(authorization) = &self.authorization {
            let field = if prefix.is_empty() {
                "authorization".to_owned()
            } else {
                format!("{prefix}.authorization")
            };
            errors.extend(authorization.findings(&field, None));
        }
        errors
    }
}

/// Credentials remain attempt-local; no headers, URL or credential can be
/// supplied by a workflow, which supplies only a command body. The parent
/// durable boundary records successful reads and freezes each command first.
pub struct ExternalHttpConnection {
    config: ExternalHttpConfig,
    base: ServiceBaseUrl,
    response_schema: Arc<JSONSchema>,
    tokens: Option<Arc<dyn TokenProvider>>,
    is_service_function: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct GetRequest {
    path: String,
    #[serde(default)]
    query: BTreeMap<String, String>,
}

/// The external-get call output. The body is open here: the connection's
/// operator-owned response schema constrains it in the runtime configuration.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ExternalResponse {
    pub(crate) status: u16,
    /// The parsed JSON response body, or null for an empty body.
    pub(crate) body: Value,
}

impl ExternalResponse {
    /// The value that a step reads. The body moves, because a second copy of a
    /// large one would not be counted.
    pub(crate) fn into_value(self) -> Value {
        Value::Object(
            [
                ("status".to_owned(), self.status.into()),
                ("body".to_owned(), self.body),
            ]
            .into_iter()
            .collect(),
        )
    }
}

impl ExternalHttpConnection {
    pub fn new(
        config: &ExternalHttpConfig,
        tokens: Option<Arc<dyn TokenProvider>>,
    ) -> Result<Self> {
        config.validate()?;
        if config.authorization.is_some() != tokens.is_some() {
            return Err(CoordinatorError::new(
                "coordinator.external-http.configuration",
                "the external read credential provider does not match its configured identity",
            )
            .suggest(
                "Supply the configured read token provider, or remove it for a public read.",
            ));
        }
        Ok(Self {
            config: config.clone(),
            base: ServiceBaseUrl::new(config.base_url.clone()).map_err(|_| {
                CoordinatorError::new(
                    "coordinator.external-http.configuration",
                    "invalid service base URL",
                )
            })?,
            response_schema: Arc::new(crate::definition::compile_schema(
                &config.response_schema.0,
            )?),
            tokens,
            is_service_function: false,
        })
    }

    /// The connection to one bound service function. Calls use the function
    /// host credential: the OAuth client's tokens or the static host key.
    pub fn service_function(
        config: &ServiceFunctionConfig,
        tokens: Arc<dyn TokenProvider>,
    ) -> Result<Self> {
        let transport = config.transport();
        let oauth = transport
            .authorization
            .is_some()
            .then(|| Arc::clone(&tokens));
        let mut connection = Self::new(&transport, oauth)?;
        connection.tokens = Some(tokens);
        connection.is_service_function = true;
        Ok(connection)
    }

    /// One attempt at the configured read. Before the final attempt, a busy or
    /// failing gateway (429, 502, 503 or 504) is retryable with the wait its
    /// `Retry-After` names; on the final attempt the workflow receives it as
    /// it receives every other status.
    pub async fn get(&self, input: &Value, final_attempt: bool) -> CallOutcome {
        self.get_kept(input, final_attempt, None).await
    }

    /// [`Self::get`] that keeps only what `declared` names.
    pub(crate) async fn get_kept(
        &self,
        input: &Value,
        final_attempt: bool,
        declared: Option<&Arc<Value>>,
    ) -> CallOutcome {
        let request: GetRequest = match serde_json::from_value(input.clone()) {
            Ok(request) => request,
            Err(_) => return refused("external-invalid-command"),
        };
        if !self
            .config
            .paths
            .iter()
            .any(|path| path.as_str() == request.path)
            || request.query.len() > 16
            || request.query.iter().any(|(name, value)| {
                value.len() > 1024
                    || value.chars().any(char::is_control)
                    || !self
                        .config
                        .query_parameters
                        .as_ref()
                        .is_some_and(|names| names.iter().any(|allowed| allowed.as_str() == name))
            })
        {
            return refused("external-invalid-command");
        }
        let mut url = match self.base.join(&request.path) {
            Ok(url) => url,
            Err(_) => return refused("external-invalid-command"),
        };
        if !request.query.is_empty() {
            url.query_pairs_mut().extend_pairs(&request.query);
        }
        let timeout = Duration::from_millis(self.config.attempt_timeout_milliseconds.get());
        let answer = tokio::time::timeout(timeout, self.fetch(url, timeout, final_attempt))
            .await
            .unwrap_or_else(|_| Err(unavailable()));
        match answer {
            Ok((status, bytes)) => self
                .reply(status, bytes, declared)
                .await
                .map_or_else(refused, CallOutcome::Success),
            Err(outcome) => outcome,
        }
    }

    /// One attempt at the configured command: a single POST of the exact
    /// command body to the operator's command path, carrying the frozen
    /// request id as `Idempotency-Key` so the provider can deduplicate a
    /// repeated attempt. Nothing is retried inside the attempt. Once the
    /// request may have reached the provider, a lost, ambiguous or unusable
    /// answer is uncertain, never a provider failure. A 429 is trusted to mean
    /// the command was not processed and is retried. A 503 before the final
    /// attempt is retried too, but stays uncertain until a later attempt
    /// settles it, since it may follow an effect. A function's explicit
    /// unknown-outcome header takes precedence over status and body. The
    /// worker holds either uncertain outcome when its retry cannot land
    /// before the run deadline. An unusable `Retry-After` is ignored. Only a
    /// status `command_status` classifies as interpreted reaches the
    /// operation's pinned interpretation Transform, which receives the response.
    pub async fn command(
        &self,
        input: &Value,
        request_id: &str,
        final_attempt: bool,
    ) -> CallOutcome {
        match self
            .ready_command(
                Operation::ExternalCommand,
                input,
                request_id,
                final_attempt,
                None,
                None,
            )
            .await
        {
            Ok(call) => call.go().await,
            Err(outcome) => outcome,
        }
    }

    pub async fn function_command(
        &self,
        input: &Value,
        request_id: &str,
        final_attempt: bool,
        attempt: &FunctionAttempt<'_>,
    ) -> CallOutcome {
        match self
            .ready_command(
                Operation::InvokeServiceFunction,
                input,
                request_id,
                final_attempt,
                Some(attempt),
                None,
            )
            .await
        {
            Ok(call) => call.go().await,
            Err(outcome) => outcome,
        }
    }

    /// Look up and check the destination, then sign in. The call that comes
    /// back goes to the addresses that were checked here, and has its whole
    /// time from the moment it is sent. The time that the answer takes to parse
    /// comes after it, within the attempt.
    pub(crate) async fn ready_command<'a>(
        &'a self,
        operation: Operation,
        input: &Value,
        request_id: &str,
        final_attempt: bool,
        attempt: Option<&'a FunctionAttempt<'a>>,
        declared: Option<&'a Arc<Value>>,
    ) -> std::result::Result<ReadyCall<'a>, CallOutcome> {
        let Some(path) = &self.config.command_path else {
            return Err(refused("operation-unbound"));
        };
        if !crate::adapters::valid_key(request_id) {
            return Err(refused("invalid-command"));
        }
        let body = match serde_json::to_vec(input) {
            Ok(body)
                if input.is_object()
                    && body.len() as u64 <= crate::operations::MAXIMUM_HTTP_RESPONSE_BYTES =>
            {
                body
            }
            _ => return Err(refused("external-invalid-command")),
        };
        let url = self
            .base
            .join(path.as_str())
            .map_err(|_| refused("external-invalid-command"))?;
        let timeout = Duration::from_millis(self.config.attempt_timeout_milliseconds.get());
        let (request, caller) = tokio::time::timeout(
            PREPARATION_TIMEOUT,
            self.request(url, reqwest::Method::POST, PREPARATION_TIMEOUT, timeout),
        )
        .await
        .unwrap_or_else(|_| Err(unavailable()))?;
        let mut request = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", request_id)
            .body(body);
        if self.is_service_function {
            request = request.header(reqwest::header::ACCEPT_ENCODING, "identity");
        }
        Ok(ReadyCall::new(operation, timeout, async move {
            let mut deadline = tokio::time::Instant::now() + timeout;
            if let Some(attempt) = attempt {
                deadline = deadline.min(attempt.deadline);
                request = match run_context(request, attempt, deadline) {
                    Some(request) => request,
                    None => return unavailable(),
                };
            }
            let answer =
                tokio::time::timeout_at(deadline, self.send_command(request, final_attempt))
                    .await
                    .unwrap_or_else(|_| Err(uncertain("attempt-timeout")));
            match answer {
                Ok((status, bytes)) => self
                    .reply(status, bytes, declared)
                    .await
                    .map_or_else(uncertain, CallOutcome::Success),
                Err(outcome) => outcome,
            }
        })
        .signed_in_as(caller))
    }

    async fn send_command(
        &self,
        request: reqwest::RequestBuilder,
        final_attempt: bool,
    ) -> std::result::Result<Answer, CallOutcome> {
        let response = match request.send().await {
            Ok(response) => response,
            // A refused or failed connection carried no request.
            Err(error) if error.is_connect() => return Err(unavailable()),
            Err(error) if error.is_timeout() => return Err(uncertain("attempt-timeout")),
            Err(_) => return Err(uncertain("transport-uncertain")),
        };
        let headers = response.headers();
        let outcome_unknown = self.is_service_function
            && headers
                .get_all("registry-function-outcome")
                .iter()
                .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
                .any(|value| value.trim_ascii().eq_ignore_ascii_case(b"unknown"));
        let status = response.status();
        if outcome_unknown {
            return Err(retry_or_report_uncertain(status, headers, final_attempt));
        }
        match command_status(status) {
            CommandStatus::Interpreted => {}
            // A redirect is never followed. It may answer an accepted command.
            CommandStatus::Redirect => return Err(uncertain("external-redirect")),
            CommandStatus::RateLimited => {
                return Err(CallOutcome::Retryable {
                    code: "external-rate-limited".into(),
                    retry_after: command_retry_after(headers),
                })
            }
            CommandStatus::Unavailable => {
                return Err(retry_or_report_uncertain(status, headers, final_attempt));
            }
            CommandStatus::Gateway => return Err(uncertain("transport-uncertain")),
            CommandStatus::ServerFailure => return Err(uncertain("external-uncertain")),
        }
        if self.is_service_function
            && headers
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
                .map(<[u8]>::trim_ascii)
                .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
        {
            return Err(uncertain("function-answer-encoded"));
        }
        match read_bounded(response, self.config.maximum_response_bytes.get()).await {
            Ok(bytes) => Ok((status, bytes)),
            Err(BoundedReadError::Transport(_)) => Err(uncertain("transport-uncertain")),
            Err(_) => Err(uncertain(crate::kept::TOO_LARGE)),
        }
    }

    async fn fetch(
        &self,
        url: Url,
        timeout: Duration,
        final_attempt: bool,
    ) -> std::result::Result<Answer, CallOutcome> {
        let (request, _) = self
            .request(url, reqwest::Method::GET, timeout, timeout)
            .await?;
        let response = request.send().await.map_err(|_| unavailable())?;
        let status = response.status();
        if status.is_redirection() {
            return Err(refused("external-redirect"));
        }
        if !final_attempt {
            // A gateway's error page is rarely JSON, so a retried status is
            // reported before its body is read.
            let code = match status.as_u16() {
                429 => Some("external-rate-limited"),
                502..=504 => Some("external-unavailable"),
                _ => None,
            };
            if let Some(code) = code {
                return Err(busy(code, response.headers()));
            }
        }
        match read_bounded(response, self.config.maximum_response_bytes.get()).await {
            Ok(bytes) => Ok((status, bytes)),
            Err(BoundedReadError::Transport(_)) => Err(unavailable()),
            Err(_) => Err(refused(crate::kept::TOO_LARGE)),
        }
    }

    /// One read of a receipt on the bound function's own route, under the
    /// same credential and in the context of the call that issued it. Only a
    /// 200 with a strict JSON body is an answer. The query carries the receipt,
    /// so no URL or response value is reported.
    pub async fn function_receipt(
        &self,
        receipt: &[(&str, &str)],
        attempt: &FunctionAttempt<'_>,
    ) -> CallOutcome {
        let Some(route) = self
            .config
            .command_path
            .as_ref()
            .filter(|_| self.is_service_function)
        else {
            return refused("external-invalid-command");
        };
        let mut url = match self.base.join(route.as_str()) {
            Ok(url) => url,
            Err(_) => return refused("external-invalid-command"),
        };
        url.query_pairs_mut().extend_pairs(receipt);
        let timeout = Duration::from_millis(self.config.attempt_timeout_milliseconds.get());
        let deadline = attempt.deadline.min(tokio::time::Instant::now() + timeout);
        let read = async {
            let request = match self
                .request(url, reqwest::Method::GET, timeout, timeout)
                .await
            {
                Ok((request, _)) => request.header(reqwest::header::ACCEPT_ENCODING, "identity"),
                Err(outcome) => return outcome,
            };
            let Some(request) = run_context(request, attempt, deadline) else {
                return unavailable();
            };
            let response = match request.send().await {
                Ok(response) => response,
                Err(_) => return unavailable(),
            };
            match response.status().as_u16() {
                200 => {}
                429 | 502..=504 => return unavailable(),
                _ => return refused("external-receipt-refused"),
            }
            if response.headers().contains_key("registry-function-outcome") {
                return refused("external-receipt-refused");
            }
            // A receipt goes to a person in one request, without a permit, a
            // schema or a cut. So it stays small.
            let limit = self
                .config
                .maximum_response_bytes
                .get()
                .min(SMALL_RESPONSE_BYTES);
            match read_bounded(response, limit).await {
                Ok(bytes) => parse_json_strict(&bytes).map_or_else(
                    |_| refused("external-invalid-response"),
                    CallOutcome::Success,
                ),
                Err(BoundedReadError::Transport(_)) => unavailable(),
                Err(_) => refused("external-invalid-response"),
            }
        };
        tokio::time::timeout_at(deadline, read)
            .await
            .unwrap_or_else(|_| unavailable())
    }

    /// A request to the validated destination with its attempt credential, and
    /// the digest of the caller that the credential names.
    async fn request(
        &self,
        url: Url,
        method: reqwest::Method,
        lookup: Duration,
        timeout: Duration,
    ) -> std::result::Result<(reqwest::RequestBuilder, Option<[u8; 32]>), CallOutcome> {
        // The destination was reviewed by the operator. Institutional HTTPS
        // peers may be private, but metadata and non-loopback cleartext remain
        // denied. Each request connects to only the addresses validated here.
        let Some(selected) = crate::outbound::select_endpoint(&url) else {
            return Err(refused("external-destination-refused"));
        };
        let validated = match crate::outbound::fetch_policy(&selected)
            .validate_dns_pinned_for_immediate_fetch_with_timeout(&url, lookup)
            .await
        {
            Ok(validated) => validated,
            Err(
                FetchUrlError::Dns { .. }
                | FetchUrlError::NoAddresses
                | FetchUrlError::ValidationTimeout { .. }
                | FetchUrlError::ValidationTask(_),
            ) => return Err(unavailable()),
            Err(_) => return Err(refused("external-destination-refused")),
        };
        let connect = if method == reqwest::Method::POST {
            connection_time(timeout)
        } else {
            timeout
        };
        let mut request =
            match validated.immediate_request_with_connect_timeout(method, timeout, connect) {
                Ok(request) => request.header(reqwest::header::ACCEPT, "application/json"),
                Err(_) => return Err(refused("external-destination-refused")),
            };
        let mut caller = None;
        if let Some(tokens) = &self.tokens {
            let token = match tokens.bearer_token().await {
                Ok(token) => token,
                Err(error) => return Err(crate::adapters::token_failure(&error)),
            };
            request = request.header(
                reqwest::header::AUTHORIZATION,
                token.authorization_header_value(),
            );
            caller = token.caller_digest();
        }
        Ok((request, caller))
    }

    /// The typed `{status, body}` reply, when the body is strict JSON (or
    /// empty) and the operator's response schema accepts it. With `declared`
    /// only the fields that it names are left.
    async fn reply(
        &self,
        status: reqwest::StatusCode,
        bytes: Vec<u8>,
        declared: Option<&Arc<Value>>,
    ) -> std::result::Result<Value, &'static str> {
        let whole = Arc::clone(&self.response_schema);
        crate::kept::reply(status.as_u16(), bytes, whole, declared.cloned()).await
    }
}

/// The status and the bytes of a reply that is not parsed yet.
type Answer = (reqwest::StatusCode, Vec<u8>);

/// What a command attempt does with the provider's HTTP status before any
/// body is read. Only [`CommandStatus::Interpreted`] reaches the
/// operation's interpretation Transform; scenario checks use the same
/// classification, so a synthetic response reply cannot show the Transform
/// reading a status the worker never hands it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommandStatus {
    /// The bounded response goes to the interpretation Transform.
    Interpreted,
    /// A redirect is never followed. It may answer an accepted command, so
    /// the command is uncertain.
    Redirect,
    /// A 429 is trusted to mean the command was not processed, so it is
    /// retried.
    RateLimited,
    /// A 503 may follow an effect. It is retried before the final attempt but
    /// stays uncertain until a later attempt settles it.
    Unavailable,
    /// A gateway got no usable answer from the provider, so nobody knows what
    /// the command did, as after a lost connection.
    Gateway,
    /// Any other server failure may follow an effect, so the command is
    /// uncertain and the run holds for same-command recovery.
    ServerFailure,
}

pub(crate) fn command_status(status: reqwest::StatusCode) -> CommandStatus {
    if status.is_redirection() {
        return CommandStatus::Redirect;
    }
    match status.as_u16() {
        429 => CommandStatus::RateLimited,
        502 | 504 => CommandStatus::Gateway,
        503 => CommandStatus::Unavailable,
        500..=599 => CommandStatus::ServerFailure,
        _ => CommandStatus::Interpreted,
    }
}

/// Interpret one provider response to a command with the project's pinned
/// pure Transform. The response is held to its declared
/// schema before the Transform reads it. Anything the Transform cannot turn into
/// an accepted result or a declared refusal leaves the command uncertain,
/// never failed: the provider may already have applied it. No code carries a
/// response or command value.
pub fn interpret_command(
    definition: &crate::definition::Definition,
    call: &crate::definition::Call,
    command: &Value,
    response: Value,
    synthetic: bool,
) -> CallOutcome {
    const FAILED: &str = "external-interpretation-failed";
    let Ok(contract) = definition.operation_contract(call) else {
        return uncertain(FAILED);
    };
    if contract.check_response(&response).is_err() {
        return uncertain("external-invalid-response");
    }
    let Some(interpret) = definition
        .workflow
        .operations
        .get(&call.alias)
        .and_then(|operation| operation.interpret.as_deref())
    else {
        return uncertain(FAILED);
    };
    // A service function's 4xx can explain a refusal, but cannot confirm
    // that a write succeeded, including during same-command recovery.
    let function_refusal = call.operation == crate::protocol::Operation::InvokeServiceFunction
        && matches!(
            response.get("status").and_then(Value::as_u64),
            Some(400..=499)
        );
    let inputs = serde_json::json!({"command":command,"response":response});
    // The Transform gets both as one value, so they share its limits.
    if let Err(code) = crate::kept::fits(&inputs) {
        return uncertain(code);
    }
    let Ok(mut value) = definition.evaluate_function(interpret, &inputs, synthetic) else {
        return uncertain(FAILED);
    };
    // The accepted result and the refusal are held to the step's own
    // contracts, so no other value can take either route.
    match value.get("state").and_then(Value::as_str) {
        Some("accepted") if !function_refusal => match value.get_mut("result").map(Value::take) {
            Some(result) if contract.check_output(&result).is_ok() => CallOutcome::Success(result),
            _ => uncertain(FAILED),
        },
        Some("refused") => match value
            .get("code")
            .and_then(Value::as_str)
            .and_then(crate::protocol::DeclaredRefusal::new)
        {
            Some(refusal)
                if serde_json::to_value(&refusal)
                    .is_ok_and(|value| contract.check_refusal(&value).is_ok()) =>
            {
                CallOutcome::DeclaredRefusal(refusal)
            }
            _ => uncertain(FAILED),
        },
        Some("uncertain") => uncertain("external-uncertain"),
        _ => uncertain(FAILED),
    }
}

/// A busy answer that names a usable wait.
/// The run context a function gateway requires of every Coordinator call.
/// `None` when no time is left to send it.
fn run_context(
    request: reqwest::RequestBuilder,
    attempt: &FunctionAttempt<'_>,
    deadline: tokio::time::Instant,
) -> Option<reqwest::RequestBuilder> {
    let millis = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_millis();
    (millis > 0).then(|| {
        request
            .header("registry-run-id", attempt.run_id.to_string())
            .header("registry-run-step", attempt.step)
            .header("registry-run-attempt", attempt.number.to_string())
            .header("registry-run-timeout", millis.to_string())
    })
}

fn busy(code: &str, headers: &reqwest::header::HeaderMap) -> CallOutcome {
    CallOutcome::Retryable {
        code: code.into(),
        retry_after: match RetryAfter::from_headers(headers) {
            RetryAfter::Absent => None,
            RetryAfter::Seconds(seconds) if seconds <= MAXIMUM_RETRY_AFTER_SECONDS => {
                Some(Duration::from_secs(seconds))
            }
            _ => return refused("external-unusable-retry-after"),
        },
    }
}

/// The wait a retryable command answer names. An unusable hint is ignored
/// and the retry follows the ordinary backoff schedule.
fn command_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    match RetryAfter::from_headers(headers) {
        RetryAfter::Seconds(seconds) if seconds <= MAXIMUM_RETRY_AFTER_SECONDS => {
            Some(Duration::from_secs(seconds))
        }
        _ => None,
    }
}

fn retry_or_report_uncertain(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    final_attempt: bool,
) -> CallOutcome {
    if final_attempt {
        return uncertain("external-uncertain");
    }
    let code = if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        "external-unavailable"
    } else {
        "external-uncertain"
    };
    CallOutcome::UncertainRetryable {
        code: code.into(),
        retry_after: command_retry_after(headers),
    }
}

fn uncertain(code: &str) -> CallOutcome {
    CallOutcome::Uncertain { code: code.into() }
}

fn refused(code: &str) -> CallOutcome {
    CallOutcome::Refused { code: code.into() }
}

pub(crate) fn unavailable() -> CallOutcome {
    CallOutcome::Retryable {
        code: "external-unavailable".into(),
        retry_after: None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// 300 KB, of which only `total` is declared.
    #[tokio::test]
    async fn a_read_a_command_and_a_function_keep_only_what_is_declared() {
        use registry_platform_httputil::client::StaticToken;
        use wiremock::{matchers::any, Mock, MockServer, ResponseTemplate};

        let rows = vec![json!({"person": "undeclared", "note": "x".repeat(270)}); 1_000];
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"total": 1_000, "rows": rows})),
            )
            .expect(4)
            .mount(&server)
            .await;
        let limits = json!({"baseUrl": server.uri(), "maximumResponseBytes": 1_048_576,
            "responseSchema": {"type": "object"}});
        let mut plain = limits.clone();
        plain["paths"] = json!(["report"]);
        plain["commandPath"] = json!("report");
        let plain =
            ExternalHttpConnection::new(&serde_json::from_value(plain).unwrap(), None).unwrap();
        let mut function = limits;
        function["function"] = json!("report");
        function["hostKeyRef"] = json!("secret:env/HOST_KEY");
        let function = ExternalHttpConnection::service_function(
            &serde_json::from_value(function).unwrap(),
            Arc::new(StaticToken::new("synthetic-host-key").unwrap()),
        )
        .unwrap();
        let declared = Arc::new(json!({"type": "object", "properties": {
            "status": {"type": "integer"},
            "body": {"type": "object", "properties": {"total": {"type": "integer"}}}
        }}));
        let command = async |connection: &ExternalHttpConnection, operation, declared| {
            let ready = connection
                .ready_command(operation, &json!({}), "key", false, None, declared)
                .await;
            match ready {
                Ok(call) => call.go().await,
                Err(outcome) => outcome,
            }
        };
        let read = json!({"path": "report"});
        for outcome in [
            plain.get_kept(&read, false, Some(&declared)).await,
            command(&plain, Operation::ExternalCommand, Some(&declared)).await,
            command(&function, Operation::InvokeServiceFunction, Some(&declared)).await,
        ] {
            let CallOutcome::Success(reply) = outcome else {
                panic!("the declared part fits");
            };
            assert_eq!(reply, json!({"status": 200, "body": {"total": 1_000}}));
        }
        // Without the word nothing is cut, and 1,000 rows do not fit.
        assert!(
            matches!(plain.get(&read, false).await, CallOutcome::Refused { code }
                if code == crate::kept::TOO_COMPLEX)
        );
    }

    /// The members that are left of a connection in its identity.
    fn members(value: &impl Serialize) -> Vec<String> {
        let mut value = serde_json::to_value(value).unwrap();
        cap_identity_limits(&mut value);
        value.as_object().unwrap().keys().cloned().collect()
    }

    #[test]
    fn a_connection_has_half_of_the_time_and_at_most_five_seconds() {
        for (call, connection) in [(1, 500), (2, 1_000), (10, 5_000), (30, 5_000)] {
            assert_eq!(
                connection_time(Duration::from_secs(call)),
                Duration::from_millis(connection)
            );
        }
    }

    /// Every member that is written here enters the identity of a connection,
    /// and a change of it refuses the open runs. A setting that only tunes how
    /// calls are made has to be taken out in `cap_identity_limits`, as
    /// `maximumConcurrentCalls` and `repeatedCommand` are.
    #[test]
    fn the_members_that_enter_a_binding_identity_are_named() {
        let authorization = json!({
            "tokenEndpoint":"https://issuer.example.test/token", "clientId":"reader",
            "clientAssertionAudience":"https://issuer.example.test",
            "signingKeyRef":"secret:file/reader", "resource":"urn:example:directory",
            "scopes":["directory:read"]
        });
        let repeated = json!({
            "acknowledgement":"service-acts-once-per-key-also-while-running",
            "keyRecognizedHours":24
        });
        let external: ExternalHttpConfig = serde_json::from_value(json!({
            "baseUrl":"https://directory.example.test", "paths":["offices"],
            "queryParameters":["district"], "authorization":authorization,
            "commandPath":"requests", "responseSchema":{"type":"object"},
            "maximumConcurrentCalls":3, "repeatedCommand":repeated
        }))
        .unwrap();
        // Without `..`, so that a new member has to be decided here.
        let ExternalHttpConfig {
            base_url: _,
            paths: _,
            query_parameters: _,
            authorization: _,
            command_path: _,
            response_schema: _,
            attempt_timeout_milliseconds: _,
            maximum_response_bytes: _,
            maximum_concurrent_calls: _,
            repeated_command: _,
        } = &external;
        assert_eq!(
            members(&external),
            [
                "attemptTimeoutMilliseconds",
                "authorization",
                "baseUrl",
                "commandPath",
                "maximumResponseBytes",
                "paths",
                "queryParameters",
                "responseSchema",
            ]
        );
        let function: ServiceFunctionConfig = serde_json::from_value(json!({
            "baseUrl":"https://functions.example.test", "function":"draft-notice",
            "authorization":authorization, "hostKeyRef":"secret:file/host-key",
            "responseSchema":{"type":"object"}, "maximumConcurrentCalls":3,
            "repeatedCommand":repeated
        }))
        .unwrap();
        let ServiceFunctionConfig {
            base_url: _,
            function: _,
            authorization: _,
            host_key_ref: _,
            response_schema: _,
            attempt_timeout_milliseconds: _,
            maximum_response_bytes: _,
            maximum_concurrent_calls: _,
            repeated_command: _,
        } = &function;
        assert_eq!(
            members(&function),
            [
                "attemptTimeoutMilliseconds",
                "authorization",
                "baseUrl",
                "function",
                "hostKeyRef",
                "maximumResponseBytes",
                "responseSchema",
            ]
        );
    }

    #[test]
    fn a_binding_identity_counts_a_limit_only_up_to_the_released_maximum() {
        for (written, counted) in [
            ((500, 8_192), (500, 8_192)),
            ((2_000, 65_536), (2_000, 65_536)),
            ((2_001, 65_537), (2_000, 65_536)),
            ((120_000, 1_048_576), (2_000, 65_536)),
        ] {
            let mut identity = json!({
                "baseUrl":"https://directory.example.test",
                "attemptTimeoutMilliseconds":written.0, "maximumResponseBytes":written.1
            });
            cap_identity_limits(&mut identity);
            assert_eq!(
                identity,
                json!({
                    "baseUrl":"https://directory.example.test",
                    "attemptTimeoutMilliseconds":counted.0, "maximumResponseBytes":counted.1
                })
            );
        }
    }
}
