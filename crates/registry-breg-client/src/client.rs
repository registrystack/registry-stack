//! Canonical, bounded client for Base Registry Engine discovery and record reads.
//!
//! Registry Record decoding is shared, while BReg owns its routes, queries,
//! Problems, entity tags, and credential eligibility. This client keeps those
//! product contracts explicit while reusing private transport machinery.

use std::fmt;

use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext, TraceId};
use registry_platform_httputil::client::{
    classify_keyed_attempt, retry_keyed_mutation, BearerToken, KeyedMutationAttempt, RetryAfter,
    TokenError, TokenProvider,
};
use reqwest::header::{
    HeaderValue, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, ETAG,
    IF_MATCH, LINK, LOCATION, VARY,
};
use reqwest::{Method, Response, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::query::{breg_encoded_query, MAX_BREG_REQUEST_URI_BYTES};
use crate::transport::{exact_media_type, Transport};
use crate::*;

pub(crate) const APPLICATION_JSON: &str = "application/json";
const ANY_MEDIA_TYPE: &str = "*/*";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const MAXIMUM_PROBLEM_BYTES: usize = 8 * 1024;
const MAXIMUM_LOCATION_BYTES: usize = 2_048;
/// The response header naming the engine release that served a response.
const BREG_ENGINE_VERSION_HEADER: &str = "registry-engine-version";
const MAXIMUM_ENGINE_VERSION_BYTES: usize = 64;
const X_CONTENT_TYPE_OPTIONS: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-content-type-options");

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProblemContext {
    Default,
    ProposalThreadList,
}

/// A validated, per-request reason for BReg Batch and ingestion exchanges.
///
/// The header carries the original UTF-8 bytes as unpadded base64url. Supply
/// this value only on the operation for which the caller stated the reason.
#[derive(Clone, Debug)]
pub struct BRegAccessReason(HeaderValue);

impl BRegAccessReason {
    /// Maximum size of the reason in UTF-8 bytes.
    pub const MAX_BYTES: usize = 512;

    /// Validate a caller-stated reason before acquiring a token or sending it.
    pub fn new(value: &str) -> Result<Self, BaseRegistryClientError> {
        const INVALID_REASON: &str =
            "access reasons require nonblank UTF-8 of up to 512 bytes without control characters";
        if value.len() > Self::MAX_BYTES
            || value.trim().is_empty()
            || value.chars().any(char::is_control)
        {
            return Err(BaseRegistryClientError::invalid_request(INVALID_REASON));
        }
        let mut header = HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(value))
            .map_err(|_| BaseRegistryClientError::invalid_request(INVALID_REASON))?;
        header.set_sensitive(true);
        Ok(Self(header))
    }
}

fn with_access_reason(
    builder: reqwest::RequestBuilder,
    access_reason: Option<&BRegAccessReason>,
) -> reqwest::RequestBuilder {
    match access_reason {
        Some(reason) => builder.header("registry-access-reason", reason.0.clone()),
        None => builder,
    }
}

/// A service's statement of a party and actor, optionally tied to a run attempt.
/// All values are validated before the client acquires a credential.
#[derive(Clone)]
pub struct BRegActorStatement {
    party: HeaderValue,
    actor: HeaderValue,
    run: Option<[HeaderValue; 3]>,
}

impl BRegActorStatement {
    /// Maximum size of the actor in visible ASCII bytes.
    pub const MAX_ACTOR_BYTES: usize = 512;

    /// State a non-nil party and an actor of 1 to 512 visible ASCII bytes.
    pub fn new(party: Uuid, actor: &str) -> Result<Self, BaseRegistryClientError> {
        const INVALID_PARTY: &str = "the stated party must be a non-nil UUID";
        const INVALID_ACTOR: &str = "the stated actor requires 1 to 512 visible ASCII bytes";
        if party.is_nil() {
            return Err(BaseRegistryClientError::invalid_request(INVALID_PARTY));
        }
        if !(1..=Self::MAX_ACTOR_BYTES).contains(&actor.len())
            || !actor.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(BaseRegistryClientError::invalid_request(INVALID_ACTOR));
        }
        Ok(Self {
            party: Self::header(&party.to_string(), INVALID_PARTY)?,
            actor: Self::header(actor, INVALID_ACTOR)?,
            run: None,
        })
    }

    /// Attach or replace the run ID, step and positive attempt number together.
    /// IDs and steps accept 1 to 128 ASCII letters, digits, hyphens or underscores.
    pub fn with_run(
        mut self,
        run_id: &str,
        step: &str,
        attempt: u32,
    ) -> Result<Self, BaseRegistryClientError> {
        const INVALID_RUN: &str = "run headers require an id and a step of 1 to 128 letters, digits, hyphens or underscores, and an attempt of at least 1";
        let valid = |part: &str| {
            (1..=128).contains(&part.len())
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        if !valid(run_id) || !valid(step) || attempt == 0 {
            return Err(BaseRegistryClientError::invalid_request(INVALID_RUN));
        }
        self.run = Some([
            Self::header(run_id, INVALID_RUN)?,
            Self::header(step, INVALID_RUN)?,
            Self::header(&attempt.to_string(), INVALID_RUN)?,
        ]);
        Ok(self)
    }

    fn header(value: &str, reason: &'static str) -> Result<HeaderValue, BaseRegistryClientError> {
        let mut header = HeaderValue::from_str(value)
            .map_err(|_| BaseRegistryClientError::invalid_request(reason))?;
        header.set_sensitive(true);
        Ok(header)
    }

    fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let builder = builder
            .header("registry-acting-for", self.party.clone())
            .header("registry-acting-for-actor", self.actor.clone());
        match &self.run {
            Some([id, step, attempt]) => builder
                .header("registry-run-id", id.clone())
                .header("registry-run-step", step.clone())
                .header("registry-run-attempt", attempt.clone()),
            None => builder,
        }
    }
}

impl fmt::Debug for BRegActorStatement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BRegActorStatement")
            .field("run", &self.run.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Caller {
    Service,
    Stated(BRegActorStatement),
    Forwarded,
}

/// One explicitly initiated exchange with one Base Registry Engine deployment.
pub struct BaseRegistryClient {
    config: BaseRegistryClientConfig,
    transport: Transport,
    caller: Caller,
}

/// One file for an attachment slot, as the wire carries it.
pub(crate) struct AttachmentUpload<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) content_type: &'a str,
    pub(crate) document_type: Option<&'a str>,
}

impl BaseRegistryClient {
    pub(crate) fn without_mutation_retries(&self) -> Self {
        Self {
            config: self.config.clone().with_maximum_mutation_retries(0),
            transport: self.transport.clone(),
            caller: self.caller.clone(),
        }
    }

    pub fn new(config: BaseRegistryClientConfig) -> Result<Self, BaseRegistryClientError> {
        config.validate()?;
        let transport = Transport::new(&config)?;
        Ok(Self {
            config,
            transport,
            caller: Caller::Service,
        })
    }

    /// Derive a client that states an actor with the service's own bearer.
    ///
    /// This replaces any prior statement. Only authenticated data requests
    /// carry it, including keyed retries. Probes and metadata reads omit it.
    /// A client derived with [`Self::with_bearer_token`] cannot state an actor.
    pub fn with_actor_statement(
        &self,
        statement: BRegActorStatement,
    ) -> Result<Self, BaseRegistryClientError> {
        if matches!(self.caller, Caller::Forwarded) {
            return Err(BaseRegistryClientError::invalid_request(
                "a stated actor is sent with the service's own credential. Derive it from the service client, not from a client made with with_bearer_token",
            ));
        }
        Ok(Self {
            config: self.config.clone(),
            transport: self.transport.clone(),
            caller: Caller::Stated(statement),
        })
    }

    /// Scope BReg exchanges and their keyed resends to one inbound request.
    /// Forward the validated `traceparent` for correlation without `tracestate`.
    /// Pass `None` to clear the context. The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        let mut transport = self.transport.clone();
        transport.trace = trace.cloned();
        Self {
            config: self.config.clone(),
            transport,
            caller: self.caller.clone(),
        }
    }

    /// Return a caller-scoped client that presents `token` on authenticated
    /// exchanges while reusing this client's transport and connection pool.
    /// The derived client drops any actor statement and cannot accept one.
    ///
    /// The original client is unchanged. Each derived client owns an immutable
    /// credential, so independently derived clients may be used concurrently
    /// without replacing or observing one another's token. Keep the derived
    /// value within the inbound caller request that supplied the token.
    ///
    /// Recovery evidence and capability handles remain bound to the same BReg
    /// deployment and profile metadata. They do not identify a principal: the
    /// application must ensure a refreshed token still belongs to the original
    /// principal and source generation before recovering an attempt.
    #[must_use]
    pub fn with_bearer_token(&self, token: BearerToken) -> Self {
        let mut config = self.config.clone();
        config.token_provider = Some(std::sync::Arc::new(PerCallToken(token)));
        Self {
            config,
            transport: self.transport.clone(),
            caller: Caller::Forwarded,
        }
    }

    /// Derive a client with a different finite response-body limit, reusing the
    /// same credential provider, connection pool, and source binding. The
    /// original client and all other transport policy remain unchanged.
    pub fn with_maximum_response_bytes(
        &self,
        maximum: u64,
    ) -> Result<Self, BaseRegistryClientError> {
        let config = self.config.clone().with_maximum_response_bytes(maximum);
        config.validate()?;
        let mut transport = self.transport.clone();
        transport.maximum_response_bytes = maximum;
        Ok(Self {
            config,
            transport,
            caller: self.caller.clone(),
        })
    }

    /// Unauthenticated liveness probe. Configured bearer credentials are never
    /// acquired or sent.
    pub async fn health(&self) -> Result<BRegComplete<BRegProbeStatus>, BaseRegistryClientError> {
        self.probe(&["health"], "alive").await
    }

    /// Unauthenticated readiness probe. Configured bearer credentials are
    /// never acquired or sent.
    pub async fn ready(&self) -> Result<BRegComplete<BRegProbeStatus>, BaseRegistryClientError> {
        self.probe(&["ready"], "ready").await
    }

    /// Retrieve the caller-filtered OpenAPI document as inert bounded bytes.
    pub async fn openapi(
        &self,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        self.raw_document(&["openapi.json"], access_profile, Credential::BearerOnly)
            .await
    }

    /// Retrieve caller-filtered Registry metadata as inert bounded bytes.
    pub async fn registry_metadata(
        &self,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        self.raw_document(&["v1", "registry"], access_profile, Credential::BearerOnly)
            .await
    }

    /// Retrieve and strictly validate caller-filtered Registry Metadata v2.
    ///
    /// The returned metadata is bound to this client's exact service base.
    /// Parsing metadata bytes directly remains inert and cannot authorize a
    /// write through this client.
    pub async fn registry_contract(
        &self,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegMetadata>, BaseRegistryClientError> {
        self.registry_contract_and_engine_version(access_profile)
            .await
            .1
    }

    /// Retrieve Registry Metadata v1 as [`Self::registry_contract`] does, and
    /// also return the engine version the service reported beside it.
    ///
    /// The version is returned even when the document then fails to decode,
    /// so a caller that runs in lock-step with one engine release can name a
    /// release mismatch instead of reporting a shape failure. It is `None`
    /// when no successful response arrived, or when the response carried no
    /// well-formed `Registry-Engine-Version` header.
    pub async fn registry_contract_and_engine_version(
        &self,
        access_profile: Option<&str>,
    ) -> (
        Option<String>,
        Result<BRegComplete<BRegMetadata>, BaseRegistryClientError>,
    ) {
        let raw = match self.registry_metadata(access_profile).await {
            Ok(raw) => raw,
            Err(error) => return (None, Err(error)),
        };
        let engine_version = raw.metadata.engine_version().map(ToOwned::to_owned);
        (engine_version, self.bind_registry_contract(raw))
    }

    fn bind_registry_contract(
        &self,
        raw: BRegComplete<BRegRawDocument>,
    ) -> Result<BRegComplete<BRegMetadata>, BaseRegistryClientError> {
        let mut value = BRegMetadata::from_slice(raw.value.as_bytes())
            .map_err(|error| {
                BaseRegistryClientError::protocol_metadata(
                    StatusCode::OK.as_u16(),
                    Some(raw.metadata.trace_id().clone()),
                    error,
                )
            })?
            .bind_source(self.source_binding());
        value.proposal_settlement = raw.metadata.supports_proposal_settlement();
        Ok(BRegComplete {
            value,
            metadata: raw.metadata,
        })
    }

    /// Retrieve one caller-filtered record schema as inert bounded bytes.
    pub async fn record_schema(
        &self,
        record_type_identifier: &str,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_breg_identifier(
            record_type_identifier,
            "the Base Registry Engine entity identifier is invalid",
        )?;
        self.raw_document(
            &["v1", "schemas", record_type_identifier],
            access_profile,
            Credential::BearerOnly,
        )
        .await
    }

    /// Read one canonical UUID record as a Registry Record v1 single envelope.
    pub async fn get_record(
        &self,
        record_route: &str,
        record_identifier: &str,
        options: &BRegRecordOptions,
    ) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        let mut pairs = Vec::new();
        options.append_get_query(&mut pairs);
        crate::query::ensure_query_bound(&pairs)
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let format = options.format_value();
        let etag = if options.include_actions_value() {
            EntityTagExpectation::Forbidden
        } else {
            EntityTagExpectation::Required
        };
        let wire = self
            .get(
                &["v1", "records", record_route, record_identifier],
                &pairs,
                format.media_type(),
                Credential::Optional,
                etag,
            )
            .await?;
        decode_breg_single(wire, format, self.deployment_prefix())
    }

    /// Read up to 100 distinct UUIDs through one Get grant, in request order.
    pub async fn get_records(
        &self,
        record_route: &str,
        record_ids: &[String],
        access_profile: Option<&str>,
        access_reason: Option<&BRegAccessReason>,
    ) -> Result<BRegComplete<Vec<BRegBatchGetItem>>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        if !(1..=100).contains(&record_ids.len()) {
            return Err(BaseRegistryClientError::invalid_request(
                "Record batch Get requires 1 to 100 ids",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for id in record_ids {
            validate_record_uuid(id)?;
            if !seen.insert(id) {
                return Err(BaseRegistryClientError::invalid_request(
                    "Record batch Get ids must be distinct",
                ));
            }
        }
        let mut pairs = Vec::new();
        if let Some(profile) = access_profile {
            validate_breg_identifier(
                profile,
                "the Base Registry Engine access profile is invalid",
            )?;
            pairs.push(("accessProfile".to_owned(), profile.to_owned()));
        }
        let batch_route = format!("{record_route}:get");
        let url = self.url_with_query(&["v1", "records", &batch_route], &pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, APPLICATION_JSON)
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .body(serde_json::json!({"ids":record_ids}).to_string());
        let builder = self
            .authorize(
                with_access_reason(builder, access_reason),
                Credential::Optional,
            )
            .await?;
        let response = self.transport.send(builder).await?;
        let wire = self
            .wire(response, APPLICATION_JSON, EntityTagExpectation::Forbidden)
            .await?;
        let invalid = || body_failure(wire.status, wire.metadata.trace_id().clone());
        let value = crate::strict_json::from_slice(&wire.body).map_err(|_| invalid())?;
        let page = value
            .as_object()
            .filter(|page| page.len() == 1)
            .ok_or_else(invalid)?;
        let items = page
            .get("items")
            .and_then(Value::as_array)
            .filter(|items| items.len() == record_ids.len())
            .ok_or_else(invalid)?;
        let mut first_meta = None;
        let mut outcomes = Vec::with_capacity(record_ids.len());
        for (item, expected) in items.iter().zip(record_ids) {
            let item = item
                .as_object()
                .filter(|item| item.len() == 2)
                .ok_or_else(invalid)?;
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| *id == expected)
                .ok_or_else(invalid)?
                .to_owned();
            let outcome = if let Some(record) = item.get("record") {
                let bytes = serde_json::to_vec(record).map_err(|_| invalid())?;
                let RegistryRecordResponse::Single(record) = decode_registry_record(
                    &bytes,
                    BRegRecordFormat::Json,
                    wire.status,
                    wire.metadata.trace_id(),
                )?
                else {
                    return Err(invalid());
                };
                validate_breg_records(
                    std::slice::from_ref(&record.data),
                    &record.meta.record_type_id,
                    wire.status,
                    wire.metadata.trace_id(),
                )?;
                if record.data.record_id != id
                    || first_meta.as_ref().is_some_and(|meta| meta != &record.meta)
                {
                    return Err(invalid());
                }
                first_meta.get_or_insert_with(|| record.meta.clone());
                BRegBatchGetItem::Record {
                    id,
                    record: Box::new(record),
                }
            } else {
                let code = BRegProblemCode::ResourceNotFound.code();
                let problem = item
                    .get("problem")
                    .and_then(Value::as_object)
                    .filter(|problem| problem.len() == 1)
                    .ok_or_else(invalid)?;
                if problem.get("code").and_then(Value::as_str) != Some(code) {
                    return Err(invalid());
                }
                BRegBatchGetItem::Concealed {
                    id,
                    problem: BRegBatchGetProblem { code },
                }
            };
            outcomes.push(outcome);
        }
        Ok(BRegComplete {
            value: outcomes,
            metadata: wire.metadata,
        })
    }

    /// Retrieve the first page of one Base Registry Engine record collection.
    pub async fn list_records(
        &self,
        record_route: &str,
        request: &BRegListRequest,
    ) -> Result<BRegComplete<BRegPage<RegistryRecordCollectionResponse>>, BaseRegistryClientError>
    {
        validate_record_route(record_route)?;
        let pairs = request
            .list_query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        self.collection_page(
            record_route,
            &pairs,
            request.record_options().format_value(),
            request.record_options().access_profile_value(),
            None,
        )
        .await
    }

    /// Advance exactly one page using an opaque BReg continuation.
    pub async fn continue_list(
        &self,
        continuation: &BRegContinuation,
    ) -> Result<BRegComplete<BRegPage<RegistryRecordCollectionResponse>>, BaseRegistryClientError>
    {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        self.collection_page(
            continuation.route(),
            &pairs,
            continuation.format(),
            continuation.access_profile(),
            Some(continuation),
        )
        .await
    }

    /// Read one direct record as a native GeoJSON Feature.
    pub async fn get_geojson_record(
        &self,
        record_route: &str,
        record_identifier: &str,
        options: &BRegGeoJsonOptions,
    ) -> Result<BRegComplete<BRegGeoJsonFeature>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        let pairs = options
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let wire = self
            .get(
                &["v1", "records", record_route, record_identifier],
                &pairs,
                GEOJSON_MEDIA_TYPE,
                Credential::Optional,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        decode_geojson_feature(wire)
    }

    /// Retrieve the first page of one direct native GeoJSON collection.
    pub async fn list_geojson_records(
        &self,
        record_route: &str,
        request: &BRegGeoJsonListRequest,
    ) -> Result<BRegComplete<BRegGeoJsonPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let pairs = request
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        self.geojson_page(record_route, &pairs, request.access_profile(), None)
            .await
    }

    /// Advance exactly one native GeoJSON page.
    pub async fn continue_geojson_list(
        &self,
        continuation: &BRegGeoJsonContinuation,
    ) -> Result<BRegComplete<BRegGeoJsonPage>, BaseRegistryClientError> {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        self.geojson_page(
            continuation.route(),
            &pairs,
            continuation.access_profile(),
            Some(continuation),
        )
        .await
    }

    /// Retrieve the first page of the effective-time `:current` collection.
    pub async fn list_current_records(
        &self,
        record_route: &str,
        request: &BRegCurrentListRequest,
    ) -> Result<BRegComplete<BRegCurrentPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let pairs = request
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{record_route}:current");
        let complete = self
            .record_collection(&route, &pairs, request.format())
            .await?;
        let continuation = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegCurrentContinuation::try_from_parts(
                    record_route,
                    cursor,
                    request.format(),
                    request.access_profile().map(str::to_owned),
                    &complete.value.meta,
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegCurrentPage {
                value: complete.value,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    /// Advance exactly one effective-time `:current` page.
    pub async fn continue_current_list(
        &self,
        continuation: &BRegCurrentContinuation,
    ) -> Result<BRegComplete<BRegCurrentPage>, BaseRegistryClientError> {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{}:current", continuation.route());
        let complete = self
            .record_collection(&route, &pairs, continuation.format())
            .await?;
        if !continuation.matches_meta(&complete.value.meta) {
            return Err(body_error(&complete));
        }
        let next = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegCurrentContinuation::try_from_parts(
                    continuation.route(),
                    cursor,
                    continuation.format(),
                    continuation.access_profile().map(str::to_owned),
                    &complete.value.meta,
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegCurrentPage {
                value: complete.value,
                continuation: next,
            },
            metadata: complete.metadata,
        })
    }

    /// Retrieve the first page of one effective-time `:as-of` collection.
    pub async fn list_records_as_of(
        &self,
        record_route: &str,
        request: &BRegAsOfListRequest,
    ) -> Result<BRegComplete<BRegAsOfPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let pairs = request
            .as_of_query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{record_route}:as-of");
        let complete = self
            .record_collection(&route, &pairs, request.format())
            .await?;
        let continuation = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegAsOfContinuation::try_from_parts(
                    record_route,
                    cursor,
                    request.format(),
                    request.access_profile().map(str::to_owned),
                    &complete.value.meta,
                    request.as_of(),
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegAsOfPage {
                value: complete.value,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    /// Advance exactly one effective-time `:as-of` page.
    pub async fn continue_as_of_list(
        &self,
        continuation: &BRegAsOfContinuation,
    ) -> Result<BRegComplete<BRegAsOfPage>, BaseRegistryClientError> {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{}:as-of", continuation.route());
        let complete = self
            .record_collection(&route, &pairs, continuation.format())
            .await?;
        if !continuation.matches_meta(&complete.value.meta) {
            return Err(body_error(&complete));
        }
        let next = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegAsOfContinuation::try_from_parts(
                    continuation.route(),
                    cursor,
                    continuation.format(),
                    continuation.access_profile().map(str::to_owned),
                    &complete.value.meta,
                    continuation.as_of(),
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegAsOfPage {
                value: complete.value,
                continuation: next,
            },
            metadata: complete.metadata,
        })
    }

    /// Retrieve the first page of one retained `:snapshot` collection.
    pub async fn list_snapshot_records(
        &self,
        record_route: &str,
        request: &BRegSnapshotListRequest,
    ) -> Result<BRegComplete<BRegSnapshotPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let pairs = request
            .snapshot_query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{record_route}:snapshot");
        let complete = self
            .record_collection(&route, &pairs, request.format())
            .await?;
        let (snapshot, valid_at) = snapshot_extensions(&complete)?;
        if request
            .requested_snapshot()
            .is_some_and(|requested| requested != snapshot)
            || request.valid_at_value() != valid_at.as_deref()
        {
            return Err(body_error(&complete));
        }
        let continuation = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegSnapshotContinuation::try_from_parts(
                    record_route,
                    cursor,
                    request.format(),
                    request.access_profile().map(str::to_owned),
                    &complete.value.meta,
                    &snapshot,
                    valid_at.as_deref(),
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegSnapshotPage {
                value: complete.value,
                snapshot,
                valid_at,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    /// Advance exactly one retained snapshot page.
    pub async fn continue_snapshot_list(
        &self,
        continuation: &BRegSnapshotContinuation,
    ) -> Result<BRegComplete<BRegSnapshotPage>, BaseRegistryClientError> {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{}:snapshot", continuation.route());
        let complete = self
            .record_collection(&route, &pairs, continuation.format())
            .await?;
        if !continuation.matches_meta(&complete.value.meta) {
            return Err(body_error(&complete));
        }
        let (snapshot, valid_at) = snapshot_extensions(&complete)?;
        if snapshot != continuation.snapshot() || valid_at.as_deref() != continuation.valid_at() {
            return Err(body_error(&complete));
        }
        let next = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegSnapshotContinuation::try_from_parts(
                    continuation.route(),
                    cursor,
                    continuation.format(),
                    continuation.access_profile().map(str::to_owned),
                    &complete.value.meta,
                    &snapshot,
                    valid_at.as_deref(),
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegSnapshotPage {
                value: complete.value,
                snapshot,
                valid_at,
                continuation: next,
            },
            metadata: complete.metadata,
        })
    }

    /// Retrieve the first page of one configured relationship collection.
    pub async fn list_relationship_records(
        &self,
        record_route: &str,
        record_identifier: &str,
        path_route: &str,
        request: &BRegRelationshipListRequest,
    ) -> Result<BRegComplete<BRegRelationshipPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        validate_record_route(path_route)?;
        let pairs = request
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let complete = self
            .record_collection_segments(
                &["v1", "records", record_route, record_identifier, path_route],
                &pairs,
                request.format(),
            )
            .await?;
        let continuation = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegRelationshipContinuation::try_from_parts(
                    record_route,
                    record_identifier,
                    path_route,
                    cursor,
                    request.format(),
                    request.access_profile().map(str::to_owned),
                    &complete.value.meta,
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegRelationshipPage {
                value: complete.value,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    /// Advance exactly one configured relationship page.
    pub async fn continue_relationship_list(
        &self,
        continuation: &BRegRelationshipContinuation,
    ) -> Result<BRegComplete<BRegRelationshipPage>, BaseRegistryClientError> {
        let pairs = continuation
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let complete = self
            .record_collection_segments(
                &[
                    "v1",
                    "records",
                    continuation.route(),
                    continuation.root_record_identifier(),
                    continuation.path_route(),
                ],
                &pairs,
                continuation.format(),
            )
            .await?;
        if !continuation.matches_meta(&complete.value.meta) {
            return Err(body_error(&complete));
        }
        let next = complete
            .value
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegRelationshipContinuation::try_from_parts(
                    continuation.route(),
                    continuation.root_record_identifier(),
                    continuation.path_route(),
                    cursor,
                    continuation.format(),
                    continuation.access_profile().map(str::to_owned),
                    &complete.value.meta,
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegRelationshipPage {
                value: complete.value,
                continuation: next,
            },
            metadata: complete.metadata,
        })
    }

    /// Resolve one compiled selector to exactly one Registry Record.
    pub async fn lookup_record(
        &self,
        record_route: &str,
        request: &BRegLookupRequest,
    ) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let pairs = request
            .query_pairs()
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let route = format!("{record_route}:lookup");
        let url = self.url_with_query(&["v1", "records", &route], &pairs)?;
        let format = request.record_options().format_value();
        let mut builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, format.media_type())
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .body(
                request
                    .body()
                    .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?,
            );
        builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let wire = self
            .wire(
                response,
                format.media_type(),
                EntityTagExpectation::Forbidden,
            )
            .await?;
        decode_breg_single(wire, format, self.deployment_prefix())
    }

    /// Retrieve one bounded first page of record revisions as inert JSON bytes.
    /// This does not decode revision semantics or follow a continuation. The
    /// caller explicitly selects the history profile and owns presentation.
    pub async fn record_revisions(
        &self,
        record_route: &str,
        record_identifier: &str,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        self.raw_document(
            &[
                "v1",
                "records",
                record_route,
                record_identifier,
                "revisions",
            ],
            access_profile,
            Credential::Optional,
        )
        .await
    }

    /// Download the file held in one record attachment slot.
    ///
    /// The service must send one `Repr-Digest` for the stored file, and the
    /// client returns the bytes only when they match it.
    pub async fn download_record_attachment(
        &self,
        record_route: &str,
        record_identifier: &str,
        slot: &str,
        access_profile: Option<&str>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        validate_breg_identifier(
            slot,
            "the Base Registry Engine attachment slot identifier is invalid",
        )?;
        let pairs = access_profile_query(access_profile)?;
        let url = self.url_with_query(
            &[
                "v1",
                "records",
                record_route,
                record_identifier,
                "attachments",
                slot,
            ],
            &pairs,
        )?;
        let builder = self
            .authorize(
                self.transport.http.get(url).header(ACCEPT, ANY_MEDIA_TYPE),
                Credential::Optional,
            )
            .await?;
        let response = self.transport.send(builder).await?;
        let status = response.status();
        let digest = if status == StatusCode::OK {
            let trace_id = breg_trace_id(status, response.headers())?;
            parse_representation_digest(status, response.headers(), &trace_id, true)?
        } else {
            None
        };
        let complete = self
            .attachment_wire_limit(response, MAX_BREG_ATTACHMENT_BYTES)
            .await?;
        match digest {
            Some((value, expected))
                if expected == Sha256::digest(complete.value.as_bytes()).as_slice() =>
            {
                Ok(BRegComplete {
                    value: complete
                        .value
                        .with_verified_digest(BRegRepresentationDigest::new(value)),
                    metadata: complete.metadata,
                })
            }
            _ => Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::RepresentationDigest,
                Some(complete.metadata.trace_id().clone()),
            )),
        }
    }

    /// Retrieve one exact positive revision as a Registry Record single envelope.
    pub async fn get_record_revision(
        &self,
        record_route: &str,
        record_identifier: &str,
        revision: u64,
        options: &BRegRecordOptions,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        validate_record_uuid(record_identifier)?;
        if revision == 0 || revision > i64::MAX as u64 {
            return Err(BaseRegistryClientError::invalid_request(
                "the Base Registry Engine revision must be a positive signed 64-bit integer",
            ));
        }
        if options.include_actions_value() {
            return Err(BaseRegistryClientError::invalid_request(
                crate::query::INCLUDE_ACTIONS_UNSUPPORTED,
            ));
        }
        let mut pairs = Vec::new();
        options.append_query(&mut pairs);
        crate::query::ensure_query_bound(&pairs)
            .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        let revision = revision.to_string();
        let format = options.format_value();
        let wire = self
            .get(
                &[
                    "v1",
                    "records",
                    record_route,
                    record_identifier,
                    "revisions",
                    &revision,
                ],
                &pairs,
                format.media_type(),
                Credential::Optional,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        let body = wire.body.clone();
        let media_type = wire.media_type.clone();
        let complete = decode_breg_single(wire, format, self.deployment_prefix())?;
        if complete.value.data.record_id != record_identifier
            || complete.value.data.revision_id != revision
        {
            return Err(body_error(&complete));
        }
        Ok(BRegComplete {
            value: BRegRawDocument::new(media_type, body),
            metadata: complete.metadata,
        })
    }

    /// Read the creation revision (revision 1) of one record, the only source
    /// of an event record's recorded time.
    ///
    /// Performs exactly one exchange. Returns `None` when the caller cannot
    /// read that revision (a 403 or 404 problem answer); the absence is never
    /// replaced by another timestamp. Every other failure is returned, and a
    /// revision 1 document that is not the record's creation is a body failure.
    /// The retained evidence binds the response's record type, record identifier,
    /// revision and creation time.
    pub async fn event_record_creation_revision(
        &self,
        record_route: &str,
        record_identifier: &str,
        access_profile: Option<&str>,
    ) -> Result<Option<BRegCreationRevision>, BaseRegistryClientError> {
        let mut options = BRegRecordOptions::default();
        if let Some(access_profile) = access_profile {
            options = options
                .access_profile(access_profile)
                .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
        }
        let document = match self
            .get_record_revision(record_route, record_identifier, 1, &options)
            .await
        {
            Ok(document) => document,
            Err(
                BaseRegistryClientError::Problem {
                    status: 403 | 404, ..
                }
                | BaseRegistryClientError::UnrecognizedProblem {
                    status: 403 | 404, ..
                },
            ) => return Ok(None),
            Err(error) => return Err(error),
        };
        let trace_id = document.metadata.trace_id().clone();
        let value = decode_exact_json(document.value.as_bytes())
            .map_err(|_| body_failure(200, trace_id.clone()))?;
        BRegCreationRevision::from_document(record_identifier, &value)
            .map(Some)
            .map_err(|_| body_failure(200, trace_id))
    }

    /// Execute one metadata-bound direct Create.
    ///
    /// A Create whose outcome is unknown is resent identically under the same
    /// idempotency key, at most as many times as the configured mutation retry
    /// count; see [`BaseRegistryClientError::is_outcome_unknown`].
    pub async fn create_record(
        &self,
        operation: &BRegCreateBinding,
        request: &BRegCreateRequest,
        idempotency_key: &BRegIdempotencyKey,
        format: BRegRecordFormat,
    ) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
        self.validate_create_binding(operation, request)?;
        if !request.matches_recovery_execution(operation, idempotency_key, format) {
            return Err(BaseRegistryClientError::invalid_request(
                "the recovered Base Registry Engine Create request does not match its original execution",
            ));
        }
        let segments = fixed_operation_segments(operation.path())?;
        let pairs = access_profile_query(Some(operation.access_profile()))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, format.media_type())
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .header("idempotency-key", idempotency_key.as_str())
            .body(request.body().to_vec());
        self.send_keyed(builder, move |response| async move {
            let wire = self
                .mutation_wire(
                    response,
                    StatusCode::CREATED,
                    format.media_type(),
                    LocationExpectation::Required,
                )
                .await?;
            let complete = decode_breg_single(wire, format, self.deployment_prefix())?;
            validate_mutation_record(
                &complete,
                StatusCode::CREATED,
                operation.registry_identifier(),
                operation.dataset_identifier(),
                operation.record_type_identifier(),
            )?;
            let expected_location = format!(
                "{}{}/{}",
                self.deployment_prefix(),
                operation.path(),
                complete.value.data.record_id
            );
            if complete.metadata.location() != Some(expected_location.as_str()) {
                return Err(BaseRegistryClientError::protocol(
                    StatusCode::CREATED.as_u16(),
                    BRegProtocolFailure::Location,
                    Some(complete.metadata.trace_id().clone()),
                ));
            }
            Ok(complete)
        })
        .await
    }

    /// Execute one metadata-bound direct PATCH.
    ///
    /// A PATCH whose outcome is unknown is resent identically under the same
    /// idempotency key and entity tag, at most as many times as the configured
    /// mutation retry count; see [`BaseRegistryClientError::is_outcome_unknown`].
    pub async fn patch_record(
        &self,
        operation: &BRegPatchBinding,
        record_identifier: Uuid,
        etag: &BRegEtag,
        request: &BRegPatchRequest,
        idempotency_key: &BRegIdempotencyKey,
        format: BRegRecordFormat,
    ) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
        self.validate_patch_binding(operation, request)?;
        let path = operation.path_for_record(record_identifier);
        let segments = fixed_operation_segments(&path)?;
        let pairs = access_profile_query(Some(operation.access_profile()))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::PATCH, url)
            .header(ACCEPT, format.media_type())
            .header(CONTENT_TYPE, "application/json-patch+json")
            .header("idempotency-key", idempotency_key.as_str())
            .header(IF_MATCH, etag.as_str())
            .body(request.body().to_vec());
        self.send_keyed(builder, move |response| async move {
            let wire = self
                .mutation_wire(
                    response,
                    StatusCode::OK,
                    format.media_type(),
                    LocationExpectation::Forbidden,
                )
                .await?;
            let complete = decode_breg_single(wire, format, self.deployment_prefix())?;
            validate_mutation_record(
                &complete,
                StatusCode::OK,
                operation.registry_identifier(),
                operation.dataset_identifier(),
                operation.record_type_identifier(),
            )?;
            if complete.value.data.record_id != record_identifier.to_string() {
                return Err(body_failure(
                    StatusCode::OK.as_u16(),
                    complete.metadata.trace_id().clone(),
                ));
            }
            Ok(complete)
        })
        .await
    }

    pub(crate) fn validate_create_binding(
        &self,
        operation: &BRegCreateBinding,
        request: &BRegCreateRequest,
    ) -> Result<(), BaseRegistryClientError> {
        if !operation.matches_source(&self.source_binding())
            || !request.matches_recovery_binding(operation)
        {
            return Err(BaseRegistryClientError::invalid_request(
                "the Base Registry Engine Create operation does not match its client or recovered request binding",
            ));
        }
        request
            .validate_fields(
                operation.writable_api_names(),
                operation.required_api_names(),
            )
            .map_err(|_| {
                BaseRegistryClientError::invalid_request(
                    "the Base Registry Engine Create request does not match the selected operation",
                )
            })
    }

    async fn attachment_wire_limit(
        &self,
        response: Response,
        maximum_bytes: u64,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let status = response.status();
        if status != StatusCode::OK {
            if status.is_success() {
                return Err(BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::Status,
                    breg_trace_id(status, response.headers()).ok(),
                ));
            }
            return Err(breg_problem(response, &self.transport).await);
        }
        let headers = response.headers().clone();
        let trace_id = breg_trace_id(status, &headers)?;
        validate_no_store(status, &headers, &trace_id)?;
        validate_exact_header(
            status,
            &headers,
            &VARY,
            "authorization",
            BRegProtocolFailure::CachePolicy,
            &trace_id,
        )?;
        validate_exact_header(
            status,
            &headers,
            &CONTENT_DISPOSITION,
            "attachment",
            BRegProtocolFailure::CachePolicy,
            &trace_id,
        )?;
        validate_exact_header(
            status,
            &headers,
            &X_CONTENT_TYPE_OPTIONS,
            "nosniff",
            BRegProtocolFailure::CachePolicy,
            &trace_id,
        )?;
        // A retained value may predate a narrower current upload policy, so
        // only the concrete media-type grammar is enforced here.
        let media_type = single_media_type(&headers)
            .filter(|value| valid_attachment_content_type(value))
            .ok_or_else(|| {
                BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::MediaType,
                    Some(trace_id.clone()),
                )
            })?;
        if breg_response_etag(status, &headers, &trace_id)?.is_some() {
            return Err(etag_failure(status, trace_id));
        }
        if breg_response_link(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::ProfileLink,
                Some(trace_id),
            ));
        }
        if breg_response_location(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Location,
                Some(trace_id),
            ));
        }
        let body = self
            .transport
            .read(
                response,
                maximum_bytes.min(self.config.maximum_response_bytes),
            )
            .await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(media_type, body),
            metadata: BRegResponseMetadata::new(trace_id, None),
        })
    }

    fn validate_patch_binding(
        &self,
        operation: &BRegPatchBinding,
        request: &BRegPatchRequest,
    ) -> Result<(), BaseRegistryClientError> {
        if !operation.matches_source(&self.source_binding()) {
            return Err(BaseRegistryClientError::invalid_request(
                "the Base Registry Engine PATCH operation belongs to another client source",
            ));
        }
        request
            .validate_fields(
                operation.readable_api_names(),
                operation.writable_api_names(),
                operation.removable_api_names(),
            )
            .map_err(|_| {
                BaseRegistryClientError::invalid_request(
                    "the Base Registry Engine PATCH request does not match the selected operation",
                )
            })
    }

    pub(crate) fn source_binding(&self) -> String {
        self.transport.base_url.as_url().as_str().to_owned()
    }

    fn deployment_prefix(&self) -> &str {
        self.transport
            .base_url
            .as_url()
            .path()
            .trim_end_matches('/')
    }

    async fn probe(
        &self,
        segments: &[&str],
        expected_status: &str,
    ) -> Result<BRegComplete<BRegProbeStatus>, BaseRegistryClientError> {
        let wire = self
            .get(
                segments,
                &[],
                APPLICATION_JSON,
                Credential::None,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        let complete = decode_breg_json::<BRegProbeStatus>(wire)?;
        if complete.value.status != expected_status {
            return Err(BaseRegistryClientError::protocol(
                StatusCode::OK.as_u16(),
                BRegProtocolFailure::Body,
                Some(complete.metadata.trace_id().clone()),
            ));
        }
        Ok(complete)
    }

    async fn raw_document(
        &self,
        segments: &[&str],
        access_profile: Option<&str>,
        credential: Credential,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let pairs = access_profile_query(access_profile)?;
        let wire = self
            .get(
                segments,
                &pairs,
                APPLICATION_JSON,
                credential,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(wire.media_type, wire.body),
            metadata: wire.metadata,
        })
    }

    async fn collection_page(
        &self,
        record_route: &str,
        pairs: &[(String, String)],
        format: BRegRecordFormat,
        access_profile: Option<&str>,
        expected: Option<&BRegContinuation>,
    ) -> Result<BRegComplete<BRegPage<RegistryRecordCollectionResponse>>, BaseRegistryClientError>
    {
        validate_record_route(record_route)?;
        let wire = self
            .get(
                &["v1", "records", record_route],
                pairs,
                format.media_type(),
                Credential::Optional,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        let complete = decode_breg_collection(wire, format, self.deployment_prefix())?;
        if expected.is_some_and(|expected| !expected.matches_meta(&complete.value.meta)) {
            return Err(body_failure(
                StatusCode::OK.as_u16(),
                complete.metadata.trace_id().clone(),
            ));
        }
        let continuation = complete
            .value
            .page_info
            .next_cursor
            .as_ref()
            .map(|cursor| {
                BRegContinuation::try_from_parts(
                    record_route,
                    cursor,
                    format,
                    access_profile.map(str::to_owned),
                    &complete.value.meta,
                )
            })
            .transpose()
            .map_err(|_| {
                BaseRegistryClientError::protocol(
                    StatusCode::OK.as_u16(),
                    BRegProtocolFailure::Body,
                    Some(complete.metadata.trace_id().clone()),
                )
            })?;
        Ok(BRegComplete {
            value: BRegPage {
                value: complete.value,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    async fn record_collection(
        &self,
        route: &str,
        pairs: &[(String, String)],
        format: BRegRecordFormat,
    ) -> Result<BRegComplete<RegistryRecordCollectionResponse>, BaseRegistryClientError> {
        self.record_collection_segments(&["v1", "records", route], pairs, format)
            .await
    }

    async fn record_collection_segments(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        format: BRegRecordFormat,
    ) -> Result<BRegComplete<RegistryRecordCollectionResponse>, BaseRegistryClientError> {
        let wire = self
            .get(
                segments,
                pairs,
                format.media_type(),
                Credential::Optional,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        decode_breg_collection(wire, format, self.deployment_prefix())
    }

    async fn geojson_page(
        &self,
        record_route: &str,
        pairs: &[(String, String)],
        access_profile: Option<&str>,
        _expected: Option<&BRegGeoJsonContinuation>,
    ) -> Result<BRegComplete<BRegGeoJsonPage>, BaseRegistryClientError> {
        validate_record_route(record_route)?;
        let wire = self
            .get(
                &["v1", "records", record_route],
                pairs,
                GEOJSON_MEDIA_TYPE,
                Credential::Optional,
                EntityTagExpectation::Forbidden,
            )
            .await?;
        let complete = decode_geojson_collection(wire)?;
        let continuation = complete
            .value
            .registry
            .page_info
            .next_cursor
            .as_deref()
            .map(|cursor| {
                BRegGeoJsonContinuation::try_from_parts(
                    record_route,
                    cursor,
                    access_profile.map(str::to_owned),
                )
            })
            .transpose()
            .map_err(|_| body_error(&complete))?;
        Ok(BRegComplete {
            value: BRegGeoJsonPage {
                value: complete.value,
                continuation,
            },
            metadata: complete.metadata,
        })
    }

    /// Execute one metadata-bound JSON POST without link following. A POST
    /// that carries an idempotency key is resent identically under that key
    /// while its outcome is unknown, at most as many times as the configured
    /// mutation retry count; one without a key is sent once.
    pub(crate) async fn execute_bound_json(
        &self,
        path: &str,
        access_profile: &str,
        body: Vec<u8>,
        idempotency_key: Option<&BRegIdempotencyKey>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        self.execute_bound_json_with_access_reason(
            path,
            access_profile,
            body,
            idempotency_key,
            None,
        )
        .await
    }

    pub(crate) async fn execute_bound_json_with_access_reason(
        &self,
        path: &str,
        access_profile: &str,
        body: Vec<u8>,
        idempotency_key: Option<&BRegIdempotencyKey>,
        access_reason: Option<&BRegAccessReason>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let segments = bound_json_operation_segments(path)?;
        let pairs = access_profile_query(Some(access_profile))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let mut builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, APPLICATION_JSON)
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .body(body);
        builder = with_access_reason(builder, access_reason);
        let decode = move |response| async move {
            let wire = self.bound_json_wire(response, StatusCode::OK).await?;
            crate::strict_json::from_slice(&wire.body)
                .map_err(|_| body_failure(wire.status, wire.metadata.trace_id().clone()))?;
            Ok(BRegComplete {
                value: BRegRawDocument::new(wire.media_type, wire.body),
                metadata: wire.metadata,
            })
        };
        let Some(key) = idempotency_key else {
            builder = self.authorize(builder, Credential::Optional).await?;
            return decode(self.transport.send(builder).await?).await;
        };
        builder = builder.header("idempotency-key", key.as_str());
        self.send_keyed(builder, decode).await
    }

    pub(crate) async fn proposal_attachment_exchange(
        &self,
        link: &BRegProposalLink,
        file: Option<AttachmentUpload<'_>>,
        key: Option<&BRegIdempotencyKey>,
        maximum_bytes: u64,
        bound_query: Option<&[(String, String)]>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let (path, version) = link
            .path()
            .split_once('?')
            .map_or((link.path(), None), |(path, query)| {
                (path, query.strip_prefix("submissionVersion="))
            });
        let segments = fixed_operation_segments(path)?;
        let mut pairs = access_profile_query(Some(link.access_profile()))?;
        if let Some(query) = bound_query {
            pairs.extend_from_slice(query);
        } else if let Some(version) = version {
            pairs.push(("submissionVersion".to_owned(), version.to_owned()));
        }
        let url = self.url_with_query(&segments, &pairs)?;
        let method = match link.method() {
            "GET" => Method::GET,
            "POST" => Method::POST,
            "PATCH" => Method::PATCH,
            "DELETE" => Method::DELETE,
            _ => {
                return Err(BaseRegistryClientError::invalid_request(
                    "invalid Proposal attachment operation",
                ));
            }
        };
        let mut builder = self.transport.http.request(method, url).header(
            ACCEPT,
            if link.method() == "GET" {
                ANY_MEDIA_TYPE
            } else {
                APPLICATION_JSON
            },
        );
        if let Some(etag) = link.if_match() {
            builder = builder.header(IF_MATCH, etag);
        }
        if let Some(file) = file {
            builder = builder.header(CONTENT_TYPE, file.content_type);
            if let Some(document_type) = file.document_type {
                builder = builder.header("registry-document-type", document_type);
            }
            builder = builder.body(file.bytes.to_vec());
        }
        if let Some(key) = key {
            self.send_keyed(
                builder.header("idempotency-key", key.as_str()),
                move |response| async move {
                    let wire = self
                        .proposal_wire(response, StatusCode::OK, ProblemContext::Default)
                        .await?;
                    Ok(BRegComplete {
                        value: BRegRawDocument::new(wire.media_type, wire.body),
                        metadata: wire.metadata,
                    })
                },
            )
            .await
        } else {
            let builder = self.authorize(builder, Credential::Optional).await?;
            self.attachment_wire_limit(self.transport.send(builder).await?, maximum_bytes)
                .await
        }
    }

    pub(crate) async fn proposal_exchange(
        &self,
        link: &BRegProposalLink,
        body: Option<Vec<u8>>,
        key: Option<&BRegIdempotencyKey>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let builder = self.proposal_request(link, body)?;
        if let Some(key) = key {
            self.send_keyed(
                builder.header("idempotency-key", key.as_str()),
                |response| self.decode_proposal_response(response, StatusCode::OK),
            )
            .await
        } else {
            let builder = self.authorize(builder, Credential::Optional).await?;
            self.decode_proposal_response(self.transport.send(builder).await?, StatusCode::OK)
                .await
        }
    }

    pub(crate) async fn proposal_mark_read_exchange(
        &self,
        link: &BRegProposalLink,
        body: Vec<u8>,
    ) -> Result<BRegComplete<Option<BRegRawDocument>>, BaseRegistryClientError> {
        let builder = self.proposal_request(link, Some(body))?;
        let builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let status = response.status();
        if status != StatusCode::NO_CONTENT {
            let complete = self
                .decode_proposal_response(response, StatusCode::OK)
                .await?;
            return Ok(BRegComplete {
                value: Some(complete.value),
                metadata: complete.metadata,
            });
        }

        let headers = response.headers();
        let trace_id = breg_trace_id(status, headers)?;
        validate_no_store(status, headers, &trace_id)?;
        if headers.contains_key(CONTENT_TYPE) {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        // HTTP stacks may discard an illegal 204 payload. Check its framing
        // before asking the transport to verify the bounded empty body.
        if headers.contains_key(reqwest::header::CONTENT_LENGTH)
            || headers.contains_key(reqwest::header::TRANSFER_ENCODING)
            || !self.transport.read(response, 1).await?.is_empty()
        {
            return Err(body_failure(status.as_u16(), trace_id));
        }
        Ok(BRegComplete {
            value: None,
            metadata: BRegResponseMetadata::new(trace_id, None),
        })
    }

    pub(crate) async fn proposal_review_progress_exchange(
        &self,
        link: &BRegProposalLink,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        self.proposal_review_include_exchange(link, "get-review-status", &["progress"])
            .await
    }

    pub(crate) async fn proposal_review_answers_exchange(
        &self,
        link: &BRegProposalLink,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        // The displayed context carries the live answers and message thread.
        self.proposal_review_include_exchange(link, "get-review-context", &["answers", "messages"])
            .await
    }

    async fn proposal_review_include_exchange(
        &self,
        link: &BRegProposalLink,
        operation: &str,
        includes: &[&str],
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        if link.method() != "GET" || link.operation() != operation {
            return Err(BaseRegistryClientError::invalid_request(
                "the selected Base Registry Engine Proposal review link is invalid",
            ));
        }
        let segments = fixed_operation_segments(link.path())?;
        let mut pairs = access_profile_query(Some(link.access_profile()))?;
        pairs.extend(
            includes
                .iter()
                .map(|include| ("include".to_owned(), (*include).to_owned())),
        );
        let url = self.url_with_query(&segments, &pairs)?;
        let builder = self
            .authorize(
                self.transport
                    .http
                    .get(url)
                    .header(ACCEPT, APPLICATION_JSON),
                Credential::Optional,
            )
            .await?;
        self.decode_proposal_response(self.transport.send(builder).await?, StatusCode::OK)
            .await
    }

    /// Reconciliation and status reads are single exchanges, including a
    /// POST carrying an idempotency key. Only the original send may retry.
    pub(crate) async fn proposal_observation_exchange(
        &self,
        link: &BRegProposalLink,
        receipt: Option<(Vec<u8>, &BRegIdempotencyKey)>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let builder = match receipt {
            Some((body, key)) => {
                let request = self
                    .proposal_request(link, Some(body))?
                    .header("idempotency-key", key.as_str());
                if link.path().contains("/additions/") {
                    request.query(&[("receipt", "by-key-v1")])
                } else {
                    request
                }
            }
            None => self
                .proposal_request(link, None)?
                .header("registry-proposal-status", "submission-v1"),
        };
        let request = self.authorize(builder, Credential::Optional).await?;
        self.decode_proposal_response(self.transport.send(request).await?, StatusCode::OK)
            .await
    }

    fn proposal_request(
        &self,
        link: &BRegProposalLink,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::RequestBuilder, BaseRegistryClientError> {
        let segments = fixed_operation_segments(link.path())?;
        let pairs = access_profile_query(Some(link.access_profile()))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let mut builder = self
            .transport
            .http
            .request(
                if link.method() == "POST" {
                    Method::POST
                } else {
                    Method::GET
                },
                url,
            )
            .header(ACCEPT, APPLICATION_JSON);
        if let Some(body) = body {
            builder = builder.header(CONTENT_TYPE, APPLICATION_JSON).body(body);
        }
        if let Some(etag) = link.if_match() {
            builder = builder.header(IF_MATCH, etag);
        }
        Ok(builder)
    }

    async fn decode_proposal_response(
        &self,
        response: Response,
        expected_status: StatusCode,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let wire = self
            .proposal_wire(response, expected_status, ProblemContext::Default)
            .await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(wire.media_type, wire.body),
            metadata: wire.metadata,
        })
    }

    pub(crate) async fn proposal_list_exchange(
        &self,
        path: &str,
        pairs: &[(String, String)],
        problem_context: ProblemContext,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let segments = fixed_operation_segments(path)?;
        let url = self.url_with_query(&segments, pairs)?;
        let builder = self
            .authorize(
                self.transport
                    .http
                    .get(url)
                    .header(ACCEPT, APPLICATION_JSON),
                Credential::Optional,
            )
            .await?;
        let wire = self
            .proposal_wire(
                self.transport.send(builder).await?,
                StatusCode::OK,
                problem_context,
            )
            .await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(wire.media_type, wire.body),
            metadata: wire.metadata,
        })
    }

    pub(crate) async fn execute_action_start(
        &self,
        revision: Option<&str>,
        path: &str,
        profile: &str,
        body: Vec<u8>,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let segments = fixed_operation_segments(path)?;
        let pairs = access_profile_query(Some(profile))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let builder = self
            .transport
            .http
            .post(url)
            .header(ACCEPT, APPLICATION_JSON)
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .header("idempotency-key", key.as_str())
            .body(body);
        let builder = match revision {
            Some(revision) => builder.header("registry-proposal-action-revision", revision),
            None => builder,
        };
        self.send_keyed(builder, move |response| async move {
            let wire = self
                .proposal_wire(response, StatusCode::CREATED, ProblemContext::Default)
                .await?;
            Ok(BRegComplete {
                value: BRegRawDocument::new(wire.media_type, wire.body),
                metadata: wire.metadata,
            })
        })
        .await
    }

    async fn proposal_wire(
        &self,
        response: Response,
        expected_status: StatusCode,
        problem_context: ProblemContext,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        let status = response.status();
        if !status.is_success() {
            return Err(breg_problem_in_context(response, &self.transport, problem_context).await);
        }
        if status != expected_status {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Status,
                breg_trace_id(status, response.headers()).ok(),
            ));
        }
        let headers = response.headers().clone();
        let trace = breg_trace_id(status, &headers)?;
        validate_mutation_cache_headers(status, &headers, &trace)?;
        if !exact_media_type(&headers, APPLICATION_JSON) {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::MediaType,
                Some(trace),
            ));
        }
        let etag = breg_response_etag(status, &headers, &trace)?;
        if breg_response_link(status, &headers, &trace)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::ProfileLink,
                Some(trace),
            ));
        }
        let body = self
            .transport
            .read(response, self.config.maximum_response_bytes)
            .await?;
        crate::strict_json::from_slice(&body)
            .map_err(|_| body_failure(status.as_u16(), trace.clone()))?;
        Ok(BRegWire {
            metadata: BRegResponseMetadata::new(trace, etag).with_response_bytes(body.len()),
            body,
            media_type: APPLICATION_JSON.to_owned(),
            link: None,
            status: status.as_u16(),
        })
    }

    /// GET one fixed ingestion-run JSON document without retry or link
    /// following. Ingestion routes are authenticated reads with no entity tag,
    /// profile link, or location.
    pub(crate) async fn ingestion_get_json(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        access_reason: Option<&BRegAccessReason>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let builder = self
            .transport
            .http
            .get(url)
            .header(ACCEPT, APPLICATION_JSON);
        let builder = with_access_reason(builder, access_reason);
        let builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let wire = self
            .wire(response, APPLICATION_JSON, EntityTagExpectation::Forbidden)
            .await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(wire.media_type, wire.body),
            metadata: wire.metadata,
        })
    }

    pub(crate) async fn statistics_get_raw(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        media_type: &str,
        representation_digest_required: bool,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let builder = self.transport.http.get(url).header(ACCEPT, media_type);
        let builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let (wire, representation_digest) = self
            .statistics_wire(
                response,
                StatusCode::OK,
                media_type,
                representation_digest_required,
                false,
            )
            .await?;
        if media_type == APPLICATION_JSON {
            crate::strict_json::from_slice(&wire.body)
                .map_err(|_| body_failure(wire.status, wire.metadata.trace_id().clone()))?;
        }
        Ok(BRegComplete {
            value: BRegRawDocument::with_representation_digest(
                wire.media_type,
                wire.body,
                representation_digest,
            ),
            metadata: wire.metadata,
        })
    }

    async fn statistics_wire(
        &self,
        response: Response,
        expected_status: StatusCode,
        requested_media: &str,
        representation_digest_required: bool,
        mutation: bool,
    ) -> Result<(BRegWire, Option<BRegRepresentationDigest>), BaseRegistryClientError> {
        let status = response.status();
        if status != expected_status {
            if status.is_success() {
                return Err(BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::Status,
                    breg_trace_id(status, response.headers()).ok(),
                ));
            }
            return Err(breg_problem(response, &self.transport).await);
        }
        let headers = response.headers().clone();
        let trace_id = breg_trace_id(status, &headers)?;
        validate_mutation_cache_headers(status, &headers, &trace_id)?;
        let media_type =
            statistics_response_media_type(&headers, requested_media).ok_or_else(|| {
                BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::MediaType,
                    Some(trace_id.clone()),
                )
            })?;
        if breg_response_etag(status, &headers, &trace_id)?.is_some() {
            return Err(etag_failure(status, trace_id));
        }
        let link = breg_response_link(status, &headers, &trace_id)?;
        if mutation && link.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::ProfileLink,
                Some(trace_id),
            ));
        }
        if breg_response_location(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Location,
                Some(trace_id),
            ));
        }
        let digest = parse_representation_digest(
            status,
            &headers,
            &trace_id,
            representation_digest_required,
        )?;
        let engine_version = breg_engine_version(&headers);
        let body = self
            .transport
            .read(response, self.config.maximum_response_bytes)
            .await?;
        let representation_digest = match digest {
            Some((value, expected)) if expected == Sha256::digest(&body).as_slice() => {
                Some(BRegRepresentationDigest::new(value))
            }
            Some(_) => {
                return Err(BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::RepresentationDigest,
                    Some(trace_id),
                ));
            }
            None => None,
        };
        Ok((
            BRegWire {
                body,
                metadata: BRegResponseMetadata::new(trace_id, None)
                    .with_engine_version(engine_version),
                media_type,
                link,
                status: status.as_u16(),
            },
            representation_digest,
        ))
    }

    pub(crate) async fn statistics_post_json(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        body: Vec<u8>,
        idempotency_key: &BRegIdempotencyKey,
        expected_status: StatusCode,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, APPLICATION_JSON)
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .header("idempotency-key", idempotency_key.as_str())
            .body(body);
        self.send_keyed(builder, move |response| async move {
            let (wire, representation_digest) = self
                .statistics_wire(response, expected_status, APPLICATION_JSON, true, true)
                .await?;
            crate::strict_json::from_slice(&wire.body)
                .map_err(|_| body_failure(wire.status, wire.metadata.trace_id().clone()))?;
            Ok(BRegComplete {
                value: BRegRawDocument::with_representation_digest(
                    wire.media_type,
                    wire.body,
                    representation_digest,
                ),
                metadata: wire.metadata,
            })
        })
        .await
    }

    /// POST one statistics JSON body that stores nothing: no idempotency key,
    /// no retry. The served representation digest is required and checked.
    pub(crate) async fn statistics_post_unkeyed_json(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, APPLICATION_JSON)
            .header(CONTENT_TYPE, APPLICATION_JSON)
            .body(body);
        let builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let (wire, representation_digest) = self
            .statistics_wire(response, StatusCode::OK, APPLICATION_JSON, true, true)
            .await?;
        crate::strict_json::from_slice(&wire.body)
            .map_err(|_| body_failure(wire.status, wire.metadata.trace_id().clone()))?;
        Ok(BRegComplete {
            value: BRegRawDocument::with_representation_digest(
                wire.media_type,
                wire.body,
                representation_digest,
            ),
            metadata: wire.metadata,
        })
    }

    /// POST one fixed ingestion-run JSON exchange without retry or link
    /// following. Ingestion routes carry no Idempotency-Key header: a resubmitted
    /// chunk is bound by the run's announced digests instead. A `content_type`
    /// of `None` sends no body and no Content-Type header at all, which the
    /// cancel route requires. The query pairs select the run's access profile
    /// when the exchange carries one.
    pub(crate) async fn ingestion_post_json(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        body: Vec<u8>,
        content_type: Option<&'static str>,
        expected_status: StatusCode,
        access_reason: Option<&BRegAccessReason>,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let mut builder = self
            .transport
            .http
            .request(Method::POST, url)
            .header(ACCEPT, APPLICATION_JSON);
        if let Some(media_type) = content_type {
            builder = builder.header(CONTENT_TYPE, media_type);
        }
        let builder = with_access_reason(builder.body(body), access_reason);
        let builder = self.authorize(builder, Credential::Optional).await?;
        let response = self.transport.send(builder).await?;
        let wire = self.bound_json_wire(response, expected_status).await?;
        Ok(BRegComplete {
            value: BRegRawDocument::new(wire.media_type, wire.body),
            metadata: wire.metadata,
        })
    }

    /// Execute one metadata-bound tombstone and validate its returned record identity.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_tombstone(
        &self,
        path: &str,
        access_profile: &str,
        registry_identifier: &str,
        dataset_identifier: &str,
        record_type_identifier: &str,
        record_identifier: Uuid,
        etag: &BRegEtag,
        idempotency_key: &BRegIdempotencyKey,
        format: BRegRecordFormat,
    ) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
        let segments = fixed_operation_segments(path)?;
        let pairs = access_profile_query(Some(access_profile))?;
        let url = self.url_with_query(&segments, &pairs)?;
        let builder = self
            .transport
            .http
            .request(Method::DELETE, url)
            .header(ACCEPT, format.media_type())
            .header("idempotency-key", idempotency_key.as_str())
            .header(IF_MATCH, etag.as_str());
        self.send_keyed(builder, move |response| async move {
            let wire = self
                .mutation_wire(
                    response,
                    StatusCode::OK,
                    format.media_type(),
                    LocationExpectation::Forbidden,
                )
                .await?;
            let complete = decode_breg_single(wire, format, self.deployment_prefix())?;
            validate_mutation_record(
                &complete,
                StatusCode::OK,
                registry_identifier,
                dataset_identifier,
                record_type_identifier,
            )?;
            if complete.value.data.record_id != record_identifier.to_string() {
                return Err(body_error(&complete));
            }
            Ok(complete)
        })
        .await
    }

    async fn get(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
        accept: &str,
        credential: Credential,
        etag: EntityTagExpectation,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        let url = self.url_with_query(segments, pairs)?;
        let mut builder = self.transport.http.get(url).header(ACCEPT, accept);
        builder = self.authorize(builder, credential).await?;
        let response = self.transport.send(builder).await?;
        self.wire(response, accept, etag).await
    }

    async fn authorize(
        &self,
        mut builder: reqwest::RequestBuilder,
        credential: Credential,
    ) -> Result<reqwest::RequestBuilder, BaseRegistryClientError> {
        if matches!(credential, Credential::None) {
            return Ok(builder);
        }
        let Some(provider) = &self.config.token_provider else {
            return Ok(builder);
        };
        let token = provider.bearer_token().await?;
        builder = builder.header(AUTHORIZATION, token.authorization_header_value());
        if let (Credential::Optional, Caller::Stated(statement)) = (credential, &self.caller) {
            builder = statement.apply(builder);
        }
        Ok(builder)
    }

    /// Send one idempotency-keyed mutation and decode its answer, resending
    /// the identical request under the same key while its outcome stays
    /// unknown, at most `maximum_mutation_retries` times. The credential is
    /// acquired once, so every attempt carries the same headers and body bytes.
    async fn send_keyed<T, D, F>(
        &self,
        builder: reqwest::RequestBuilder,
        decode: D,
    ) -> Result<T, BaseRegistryClientError>
    where
        D: Fn(Response) -> F,
        F: std::future::Future<Output = Result<T, BaseRegistryClientError>>,
    {
        let builder = self.authorize(builder, Credential::Optional).await?;
        let (builder, decode) = (&builder, &decode);
        retry_keyed_mutation(self.config.maximum_mutation_retries, || async move {
            let Some(attempt) = builder.try_clone() else {
                return KeyedMutationAttempt::Settled(Err(
                    BaseRegistryClientError::invalid_request(
                        "the request could not be prepared for sending",
                    ),
                ));
            };
            let response = match self.transport.send(attempt).await {
                Ok(response) => response,
                Err(error) => return keyed_attempt(Err(error), None, RetryAfter::Absent),
            };
            let status = response.status();
            let retry_after = RetryAfter::from_headers(response.headers());
            keyed_attempt(decode(response).await, Some(status), retry_after)
        })
        .await
    }

    fn url_with_query(
        &self,
        segments: &[&str],
        pairs: &[(String, String)],
    ) -> Result<reqwest::Url, BaseRegistryClientError> {
        let mut url = self.transport.url(segments)?;
        if !pairs.is_empty() {
            url.set_query(Some(&breg_encoded_query(pairs)));
        }
        if url.as_str().len() > MAX_BREG_REQUEST_URI_BYTES {
            return Err(BaseRegistryClientError::invalid_request(
                "the Base Registry Engine request URI exceeds the client bound",
            ));
        }
        Ok(url)
    }

    async fn wire(
        &self,
        response: Response,
        expected_media: &str,
        etag_expectation: EntityTagExpectation,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        self.wire_with_bound(
            response,
            expected_media,
            etag_expectation,
            self.config.maximum_response_bytes,
        )
        .await
    }

    async fn wire_with_bound(
        &self,
        response: Response,
        expected_media: &str,
        etag_expectation: EntityTagExpectation,
        maximum_bytes: u64,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        let status = response.status();
        if status != StatusCode::OK {
            return Err(breg_problem(response, &self.transport).await);
        }
        let headers = response.headers().clone();
        let trace_id = breg_trace_id(status, &headers)?;
        if !exact_media_type(&headers, expected_media) {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let etag = breg_response_etag(status, &headers, &trace_id)?;
        if matches!(etag_expectation, EntityTagExpectation::Required) != etag.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::EntityTag,
                Some(trace_id),
            ));
        }
        let link = breg_response_link(status, &headers, &trace_id)?;
        if breg_response_location(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Location,
                Some(trace_id),
            ));
        }
        let engine_version = breg_engine_version(&headers);
        let body = self
            .transport
            .read(
                response,
                self.config.maximum_response_bytes.min(maximum_bytes),
            )
            .await?;
        Ok(BRegWire {
            metadata: BRegResponseMetadata::new(trace_id, etag)
                .with_engine_version(engine_version)
                .with_action_settlement(&headers)
                .with_response_bytes(body.len()),
            body,
            media_type: expected_media.to_owned(),
            link,
            status: status.as_u16(),
        })
    }

    async fn bound_json_wire(
        &self,
        response: Response,
        expected_status: StatusCode,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        let status = response.status();
        if status != expected_status {
            if status.is_success() {
                return Err(BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::Status,
                    breg_trace_id(status, response.headers()).ok(),
                ));
            }
            return Err(breg_problem(response, &self.transport).await);
        }
        let headers = response.headers().clone();
        let trace_id = breg_trace_id(status, &headers)?;
        validate_mutation_cache_headers(status, &headers, &trace_id)?;
        if !exact_media_type(&headers, APPLICATION_JSON) {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        if breg_response_etag(status, &headers, &trace_id)?.is_some() {
            return Err(etag_failure(status, trace_id));
        }
        if breg_response_link(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::ProfileLink,
                Some(trace_id),
            ));
        }
        if breg_response_location(status, &headers, &trace_id)?.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Location,
                Some(trace_id),
            ));
        }
        let body = self
            .transport
            .read(response, self.config.maximum_response_bytes)
            .await?;
        Ok(BRegWire {
            body,
            metadata: BRegResponseMetadata::new(trace_id, None),
            media_type: APPLICATION_JSON.to_owned(),
            link: None,
            status: status.as_u16(),
        })
    }

    async fn mutation_wire(
        &self,
        response: Response,
        expected_status: StatusCode,
        expected_media: &str,
        location_expectation: LocationExpectation,
    ) -> Result<BRegWire, BaseRegistryClientError> {
        let status = response.status();
        if status != expected_status {
            if status.is_success() {
                return Err(BaseRegistryClientError::protocol(
                    status.as_u16(),
                    BRegProtocolFailure::Status,
                    breg_trace_id(status, response.headers()).ok(),
                ));
            }
            return Err(breg_problem(response, &self.transport).await);
        }
        let headers = response.headers().clone();
        let trace_id = breg_trace_id(status, &headers)?;
        validate_mutation_cache_headers(status, &headers, &trace_id)?;
        if !exact_media_type(&headers, expected_media) {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let etag = breg_response_etag(status, &headers, &trace_id)?.ok_or_else(|| {
            BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::EntityTag,
                Some(trace_id.clone()),
            )
        })?;
        let link = breg_response_link(status, &headers, &trace_id)?;
        let location = breg_response_location(status, &headers, &trace_id)?;
        if matches!(location_expectation, LocationExpectation::Required) != location.is_some() {
            return Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::Location,
                Some(trace_id),
            ));
        }
        let body = self
            .transport
            .read(response, self.config.maximum_response_bytes)
            .await?;
        let mut metadata = BRegResponseMetadata::new(trace_id, Some(etag));
        if let Some(location) = location {
            metadata = metadata.with_location(location);
        }
        Ok(BRegWire {
            body,
            metadata,
            media_type: expected_media.to_owned(),
            link,
            status: status.as_u16(),
        })
    }
}

struct PerCallToken(BearerToken);

#[async_trait]
impl TokenProvider for PerCallToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        Ok(self.0.clone())
    }
}

impl fmt::Debug for BaseRegistryClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let statement = match &self.caller {
            Caller::Stated(statement) => Some(statement),
            Caller::Service | Caller::Forwarded => None,
        };
        formatter
            .debug_struct("BaseRegistryClient")
            .field("actor_statement", &statement)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Credential {
    None,
    BearerOnly,
    Optional,
}

#[derive(Clone, Copy)]
enum EntityTagExpectation {
    Required,
    Forbidden,
}

#[derive(Clone, Copy)]
enum LocationExpectation {
    Required,
    Forbidden,
}

struct BRegWire {
    body: Vec<u8>,
    metadata: BRegResponseMetadata,
    media_type: String,
    link: Option<String>,
    status: u16,
}

fn decode_breg_json<T: serde::de::DeserializeOwned>(
    wire: BRegWire,
) -> Result<BRegComplete<T>, BaseRegistryClientError> {
    let invalid = || body_failure(wire.status, wire.metadata.trace_id().clone());
    let json = crate::strict_json::from_slice(&wire.body).map_err(|_| invalid())?;
    if !json.is_object() {
        return Err(invalid());
    }
    let value = serde_json::from_value(json).map_err(|_| invalid())?;
    Ok(BRegComplete {
        value,
        metadata: wire.metadata,
    })
}

fn decode_geojson_feature(
    wire: BRegWire,
) -> Result<BRegComplete<BRegGeoJsonFeature>, BaseRegistryClientError> {
    let status = wire.status;
    let trace_id = wire.metadata.trace_id().clone();
    if wire.link.is_some() {
        return Err(BaseRegistryClientError::protocol(
            status,
            BRegProtocolFailure::ProfileLink,
            Some(trace_id),
        ));
    }
    let value = crate::strict_json::from_slice(&wire.body)
        .map_err(|_| body_failure(status, trace_id.clone()))?;
    let value = crate::geojson::decode_feature(value)
        .map_err(|_| body_failure(status, trace_id.clone()))?;
    Ok(BRegComplete {
        value,
        metadata: wire.metadata,
    })
}

fn decode_geojson_collection(
    wire: BRegWire,
) -> Result<BRegComplete<BRegGeoJsonFeatureCollection>, BaseRegistryClientError> {
    let status = wire.status;
    let trace_id = wire.metadata.trace_id().clone();
    if wire.link.is_some() {
        return Err(BaseRegistryClientError::protocol(
            status,
            BRegProtocolFailure::ProfileLink,
            Some(trace_id),
        ));
    }
    let value = crate::strict_json::from_slice(&wire.body)
        .map_err(|_| body_failure(status, trace_id.clone()))?;
    let value = crate::geojson::decode_collection(value)
        .map_err(|_| body_failure(status, trace_id.clone()))?;
    Ok(BRegComplete {
        value,
        metadata: wire.metadata,
    })
}

fn snapshot_extensions(
    complete: &BRegComplete<RegistryRecordCollectionResponse>,
) -> Result<(String, Option<String>), BaseRegistryClientError> {
    let snapshot = complete
        .value
        .extensions
        .get("snapshot")
        .and_then(Value::as_str)
        .filter(|value| valid_snapshot_reference(value))
        .map(str::to_owned)
        .ok_or_else(|| body_error(complete))?;
    let valid_at = match complete.value.extensions.get("validAt") {
        None => None,
        Some(Value::String(value)) => Some(
            crate::read::normalize_snapshot_valid_at(value).map_err(|_| body_error(complete))?,
        ),
        Some(_) => return Err(body_error(complete)),
    };
    if complete
        .value
        .extensions
        .iter()
        .any(|(name, value)| match name.as_str() {
            "snapshot" | "validAt" => false,
            "count" => value.as_u64().is_none_or(|count| count > i64::MAX as u64),
            _ => true,
        })
    {
        return Err(body_error(complete));
    }
    Ok((snapshot, valid_at))
}

/// Classify one attempt of an idempotency-keyed mutation with the shared
/// rule. A failure with an unknown outcome on a 5xx answer, a timeout, or a
/// broken exchange may settle on a resend, unless the answer's status line
/// was 4xx; any other unknown outcome would be answered the same way again.
/// A typed 5xx the engine returns only with the attempt rolled back is a
/// known failure and is never resent.
fn keyed_attempt<T>(
    result: Result<T, BaseRegistryClientError>,
    status: Option<StatusCode>,
    retry_after: RetryAfter,
) -> KeyedMutationAttempt<T, BaseRegistryClientError> {
    classify_keyed_attempt(
        result,
        status,
        retry_after,
        BaseRegistryClientError::is_outcome_unknown,
        BaseRegistryClientError::resend_may_settle,
    )
}

fn body_error<T>(complete: &BRegComplete<T>) -> BaseRegistryClientError {
    body_failure(
        StatusCode::OK.as_u16(),
        complete.metadata.trace_id().clone(),
    )
}

fn decode_breg_single(
    wire: BRegWire,
    format: BRegRecordFormat,
    deployment_prefix: &str,
) -> Result<BRegComplete<RegistryRecordSingleResponse>, BaseRegistryClientError> {
    let status = wire.status;
    let trace_id = wire.metadata.trace_id().clone();
    let link = wire.link.clone();
    let value = decode_registry_record(&wire.body, format, status, &trace_id)?;
    let RegistryRecordResponse::Single(value) = value else {
        return Err(body_failure(status, trace_id));
    };
    validate_breg_records(
        std::slice::from_ref(&value.data),
        &value.meta.record_type_id,
        status,
        &trace_id,
    )?;
    validate_profile_link(
        link.as_deref(),
        &value.meta.record_type_id,
        deployment_prefix,
        status,
        &trace_id,
    )?;
    Ok(BRegComplete {
        value,
        metadata: wire.metadata,
    })
}

fn decode_breg_collection(
    wire: BRegWire,
    format: BRegRecordFormat,
    deployment_prefix: &str,
) -> Result<BRegComplete<RegistryRecordCollectionResponse>, BaseRegistryClientError> {
    let status = wire.status;
    let trace_id = wire.metadata.trace_id().clone();
    let link = wire.link.clone();
    let value = decode_registry_record(&wire.body, format, status, &trace_id)?;
    let RegistryRecordResponse::Collection(value) = value else {
        return Err(body_failure(status, trace_id));
    };
    validate_breg_records(&value.items, &value.meta.record_type_id, status, &trace_id)?;
    validate_profile_link(
        link.as_deref(),
        &value.meta.record_type_id,
        deployment_prefix,
        status,
        &trace_id,
    )?;
    Ok(BRegComplete {
        value,
        metadata: wire.metadata,
    })
}

fn decode_registry_record(
    body: &[u8],
    format: BRegRecordFormat,
    status: u16,
    trace_id: &TraceId,
) -> Result<RegistryRecordResponse, BaseRegistryClientError> {
    let representation = match format {
        BRegRecordFormat::Json => RegistryRecordRepresentation::Json,
        BRegRecordFormat::JsonLd => RegistryRecordRepresentation::JsonLdSharedContext,
    };
    let value = crate::strict_json::from_slice(body).map_err(|_| {
        BaseRegistryClientError::protocol(status, BRegProtocolFailure::Body, Some(trace_id.clone()))
    })?;
    RegistryRecordResponse::from_value(value, representation).map_err(|_| {
        BaseRegistryClientError::protocol(status, BRegProtocolFailure::Body, Some(trace_id.clone()))
    })
}

fn validate_breg_records(
    records: &[RegistryRecord],
    _record_type_identifier: &str,
    status: u16,
    trace_id: &TraceId,
) -> Result<(), BaseRegistryClientError> {
    if records.iter().any(|record| {
        !canonical_uuid(&record.record_id) || !canonical_positive_revision(&record.revision_id)
    }) {
        return Err(body_failure(status, trace_id.clone()));
    }
    Ok(())
}

fn validate_profile_link(
    actual: Option<&str>,
    record_type_identifier: &str,
    deployment_prefix: &str,
    status: u16,
    trace_id: &TraceId,
) -> Result<(), BaseRegistryClientError> {
    if !valid_breg_identifier(record_type_identifier) {
        return Err(body_failure(status, trace_id.clone()));
    }
    let expected = format!(
        "<{REGISTRY_RECORD_PROFILE_IDENTIFIER}>; rel=\"profile\", <{deployment_prefix}/v1/schemas/{record_type_identifier}>; rel=\"describedby\""
    );
    if actual != Some(expected.as_str()) {
        return Err(BaseRegistryClientError::protocol(
            status,
            BRegProtocolFailure::ProfileLink,
            Some(trace_id.clone()),
        ));
    }
    Ok(())
}

pub(crate) fn access_profile_query(
    access_profile: Option<&str>,
) -> Result<Vec<(String, String)>, BaseRegistryClientError> {
    let Some(access_profile) = access_profile else {
        return Ok(Vec::new());
    };
    let options = BRegRecordOptions::default()
        .access_profile(access_profile)
        .map_err(|error| BaseRegistryClientError::invalid_request(error.reason()))?;
    let mut pairs = Vec::with_capacity(1);
    options.append_query(&mut pairs);
    Ok(pairs)
}

pub(crate) fn validate_record_route(value: &str) -> Result<(), BaseRegistryClientError> {
    validate_breg_identifier(value, "the Base Registry Engine record route is invalid")
}

pub(crate) fn validate_breg_identifier(
    value: &str,
    reason: &'static str,
) -> Result<(), BaseRegistryClientError> {
    if !valid_breg_identifier(value) {
        return Err(BaseRegistryClientError::invalid_request(reason));
    }
    Ok(())
}

pub(crate) fn valid_breg_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    value.len() <= 64
        && first.is_ascii_lowercase()
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

pub(crate) fn validate_record_uuid(value: &str) -> Result<(), BaseRegistryClientError> {
    if !canonical_uuid(value) {
        return Err(BaseRegistryClientError::invalid_request(
            "the Base Registry Engine record identifier must be a canonical lowercase UUID",
        ));
    }
    Ok(())
}

fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.to_string() == value)
}

fn canonical_positive_revision(value: &str) -> bool {
    value
        .parse::<i64>()
        .ok()
        .is_some_and(|revision| revision > 0 && revision.to_string() == value)
}

fn single_media_type(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok().map(ToOwned::to_owned),
        _ => None,
    }
}

fn statistics_response_media_type(
    headers: &reqwest::header::HeaderMap,
    requested: &str,
) -> Option<String> {
    let actual = single_media_type(headers)?;
    match (requested, actual.as_str()) {
        (APPLICATION_JSON, APPLICATION_JSON)
        | (STATISTICS_CSV_MEDIA_TYPE, "text/csv; charset=utf-8") => Some(actual),
        _ => None,
    }
}

fn parse_representation_digest(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
    required: bool,
) -> Result<Option<(String, [u8; 32])>, BaseRegistryClientError> {
    let mut values = headers.get_all("repr-digest").iter();
    let Some(value) = values.next() else {
        return if required {
            Err(BaseRegistryClientError::protocol(
                status.as_u16(),
                BRegProtocolFailure::RepresentationDigest,
                Some(trace_id.clone()),
            ))
        } else {
            Ok(None)
        };
    };
    let value = value.to_str().ok();
    let parsed = value.and_then(|value| {
        let encoded = value.strip_prefix("sha-256=:")?.strip_suffix(':')?;
        let bytes = STANDARD.decode(encoded).ok()?;
        let digest: [u8; 32] = bytes.try_into().ok()?;
        (STANDARD.encode(digest) == encoded).then(|| (value.to_owned(), digest))
    });
    if values.next().is_some() || parsed.is_none() {
        return Err(BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::RepresentationDigest,
            Some(trace_id.clone()),
        ));
    }
    Ok(parsed)
}

fn breg_trace_id(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<TraceId, BaseRegistryClientError> {
    response_trace_id(headers).map_err(|_| {
        BaseRegistryClientError::protocol(status.as_u16(), BRegProtocolFailure::TraceContext, None)
    })
}

fn breg_response_etag(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
) -> Result<Option<BRegEtag>, BaseRegistryClientError> {
    let mut values = headers.get_all(ETAG).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(etag_failure(status, trace_id.clone()));
    }
    let value = value
        .to_str()
        .map_err(|_| etag_failure(status, trace_id.clone()))?;
    BRegEtag::parse(value)
        .map(Some)
        .map_err(|_| etag_failure(status, trace_id.clone()))
}

fn breg_response_link(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
) -> Result<Option<String>, BaseRegistryClientError> {
    let mut values = headers.get_all(LINK).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::ProfileLink,
            Some(trace_id.clone()),
        ));
    }
    value.to_str().map(str::to_owned).map(Some).map_err(|_| {
        BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::ProfileLink,
            Some(trace_id.clone()),
        )
    })
}

pub(crate) fn fixed_operation_segments(path: &str) -> Result<Vec<&str>, BaseRegistryClientError> {
    if path.len() > MAXIMUM_LOCATION_BYTES
        || !path.starts_with('/')
        || path.ends_with('/')
        || path.contains(['%', '?', '#', '\\'])
    {
        return Err(BaseRegistryClientError::invalid_request(
            "the selected Base Registry Engine operation path is invalid",
        ));
    }
    let segments = path[1..].split('/').collect::<Vec<_>>();
    if segments.is_empty()
        || segments.iter().any(|segment| {
            segment.is_empty()
                || *segment == "."
                || *segment == ".."
                || segment.len() > 128
                || !segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        })
    {
        return Err(BaseRegistryClientError::invalid_request(
            "the selected Base Registry Engine operation path is invalid",
        ));
    }
    Ok(segments)
}

fn bound_json_operation_segments(path: &str) -> Result<Vec<&str>, BaseRegistryClientError> {
    if !path.ends_with(":batch") {
        return fixed_operation_segments(path);
    }
    if path.len() > MAXIMUM_LOCATION_BYTES
        || !path.starts_with("/v1/records/")
        || path.contains(['%', '?', '#', '\\'])
    {
        return Err(BaseRegistryClientError::invalid_request(
            "the selected Base Registry Engine operation path is invalid",
        ));
    }
    let segments = path[1..].split('/').collect::<Vec<_>>();
    let exact_batch = matches!(segments.as_slice(), ["v1", "records", route]
        if route.strip_suffix(":batch").is_some_and(valid_operation_segment));
    if !exact_batch {
        return Err(BaseRegistryClientError::invalid_request(
            "the selected Base Registry Engine operation path is invalid",
        ));
    }
    Ok(segments)
}

fn valid_operation_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && segment.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn validate_mutation_record(
    complete: &BRegComplete<RegistryRecordSingleResponse>,
    status: StatusCode,
    expected_registry: &str,
    expected_dataset: &str,
    expected_entity: &str,
) -> Result<(), BaseRegistryClientError> {
    let value = &complete.value;
    let record = &value.data;
    if value.meta.registry_id != expected_registry
        || value.meta.dataset_id != expected_dataset
        || value.meta.record_type_id != expected_entity
        || !value.extensions.is_empty()
        || !value.meta.extensions.is_empty()
        || !record.extensions.is_empty()
    {
        return Err(body_failure(
            status.as_u16(),
            complete.metadata.trace_id().clone(),
        ));
    }
    Ok(())
}

fn valid_snapshot_reference(value: &str) -> bool {
    value.strip_prefix("breg1_").is_some_and(canonical_uuid)
}

fn validate_mutation_cache_headers(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
) -> Result<(), BaseRegistryClientError> {
    validate_no_store(status, headers, trace_id)?;
    validate_exact_header(
        status,
        headers,
        &VARY,
        "authorization, accept",
        BRegProtocolFailure::CachePolicy,
        trace_id,
    )
}

fn validate_no_store(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
) -> Result<(), BaseRegistryClientError> {
    validate_exact_header(
        status,
        headers,
        &CACHE_CONTROL,
        "no-store",
        BRegProtocolFailure::CachePolicy,
        trace_id,
    )
}

/// Read the single, well-formed engine version a response reported. The value
/// only names the peer, so an absent, repeated, or malformed header is reported
/// as no version rather than failing a response every other caller can use.
fn breg_engine_version(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let mut values = headers.get_all(BREG_ENGINE_VERSION_HEADER).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some()
        || value.is_empty()
        || value.len() > MAXIMUM_ENGINE_VERSION_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
    {
        return None;
    }
    Some(value.to_owned())
}

fn validate_exact_header(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    name: &reqwest::header::HeaderName,
    expected: &str,
    failure: BRegProtocolFailure,
    trace_id: &TraceId,
) -> Result<(), BaseRegistryClientError> {
    let mut values = headers.get_all(name).iter();
    let actual = values.next().and_then(|value| value.to_str().ok());
    if actual != Some(expected) || values.next().is_some() {
        return Err(BaseRegistryClientError::protocol(
            status.as_u16(),
            failure,
            Some(trace_id.clone()),
        ));
    }
    Ok(())
}

fn breg_response_location(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    trace_id: &TraceId,
) -> Result<Option<String>, BaseRegistryClientError> {
    let mut values = headers.get_all(LOCATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::Location,
            Some(trace_id.clone()),
        ));
    }
    let value = value.to_str().map_err(|_| {
        BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::Location,
            Some(trace_id.clone()),
        )
    })?;
    fixed_operation_segments(value).map_err(|_| {
        BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::Location,
            Some(trace_id.clone()),
        )
    })?;
    Ok(Some(value.to_owned()))
}

async fn breg_problem(response: Response, transport: &Transport) -> BaseRegistryClientError {
    breg_problem_in_context(response, transport, ProblemContext::Default).await
}

async fn breg_problem_in_context(
    response: Response,
    transport: &Transport,
    context: ProblemContext,
) -> BaseRegistryClientError {
    let status = response.status();
    let headers = response.headers().clone();
    let trace_id = match breg_trace_id(status, &headers) {
        Ok(value) => value,
        Err(error) => return error,
    };
    if let Err(error) = validate_no_store(status, &headers, &trace_id) {
        return error;
    }
    if !exact_media_type(&headers, PROBLEM_MEDIA_TYPE) {
        return BaseRegistryClientError::protocol(
            status.as_u16(),
            BRegProtocolFailure::MediaType,
            Some(trace_id),
        );
    }
    let body = match transport.read(response, MAXIMUM_PROBLEM_BYTES as u64).await {
        Ok(value) => value,
        Err(error) => return error,
    };
    let (document, extensions) = match parse_breg_problem(&body) {
        Ok(value) => value,
        Err(_) => return problem_failure(status, trace_id),
    };
    if !(400..=599).contains(&document.status)
        || document.status != status.as_u16()
        || document.trace_id != trace_id
    {
        return problem_failure(status, trace_id);
    }
    if !valid_problem_text(&document.title, 128) || !valid_problem_text(&document.detail, 256) {
        return problem_failure(status, trace_id);
    }
    let code = BRegProblemCode::ALL.into_iter().find(|candidate| {
        document.code == candidate.code()
            && document.status == candidate.status()
            && document.type_uri == candidate.type_uri()
    });
    let Some(code) = code else {
        // A malformed known code must never escape its catalog validation by
        // falling back to the semantics of an unrecognized code.
        if BRegProblemCode::ALL
            .into_iter()
            .any(|candidate| document.code == candidate.code())
            || !valid_unrecognized_problem(&document)
        {
            return problem_failure(status, trace_id);
        }
        let retain_identifiers = document.code != LEGACY_PLAN_REFUSAL_CODE;
        return BaseRegistryClientError::UnrecognizedProblem {
            status: status.as_u16(),
            trace_id,
            code: retain_identifiers.then_some(document.code),
            problem_type: retain_identifiers.then_some(document.type_uri),
        };
    };
    if (extensions.declared_field || extensions.constraint.is_some())
        && code != BRegProblemCode::MutationConflict
        || (extensions.rule.is_some() || extensions.field_rule_constraint.is_some())
            && code != BRegProblemCode::FieldRuleFailed
        || extensions
            .field_path
            .as_ref()
            .is_some_and(|(category, path)| {
                // Source-change requests refuse the whole query string as request.invalid.
                let source_change_query =
                    code == BRegProblemCode::RequestInvalid && path.as_str() == "query";
                let thread_list_location = context == ProblemContext::ProposalThreadList
                    && matches!(
                        (code, path.as_str()),
                        (BRegProblemCode::RequestInvalid, "limit" | "cursor")
                            | (BRegProblemCode::QueryCursorInvalid, "cursor")
                    );
                let field_rule_path = code == BRegProblemCode::FieldRuleFailed
                    && path
                        .as_str()
                        .strip_prefix('/')
                        .is_some_and(valid_api_problem_segment);
                !(category.permits(code)
                    || source_change_query
                    || thread_list_location
                    || field_rule_path)
            })
        || extensions.refusal_code.is_some()
            != matches!(
                code,
                BRegProblemCode::ActionRefused | BRegProblemCode::StatisticalDatasetReleaseRefused
            )
        || extensions.reason_code.is_some()
            != (code == BRegProblemCode::StatisticalDatasetVersionWithdrawn)
        || extensions.guard_reason.is_some() && code != BRegProblemCode::ActionGuardFailed
        || matches!(
            code,
            BRegProblemCode::AttachmentRequired
                | BRegProblemCode::AttachmentNotAllowed
                | BRegProblemCode::AttachmentDocumentType
                | BRegProblemCode::AttachmentVerificationPending
                | BRegProblemCode::AttachmentVerificationRejected
        ) && extensions.field_path.is_none()
        || code == BRegProblemCode::ActionRefused
            && !crate::error::bounded_refusal_label(&document.detail)
        || (code == BRegProblemCode::StatisticalDatasetReleaseRefused
            && !extensions
                .refusal_code
                .as_ref()
                .is_some_and(|value| valid_statistics_refusal_code(value.as_str())))
        || (code == BRegProblemCode::StatisticalDatasetVersionWithdrawn
            && !extensions
                .reason_code
                .as_ref()
                .is_some_and(|value| valid_statistics_reason_code(value.as_str())))
    {
        return problem_failure(status, trace_id);
    }
    BaseRegistryClientError::Problem {
        status: status.as_u16(),
        code,
        trace_id,
        field_path: extensions.field_path.map(|(_, path)| path),
        constraint: extensions.constraint,
        rule: extensions.rule,
        field_rule_constraint: extensions.field_rule_constraint,
        refusal_code: extensions
            .refusal_code
            .or(extensions.reason_code)
            .or(extensions.guard_reason),
    }
}

fn valid_problem_text(value: &str, maximum_chars: usize) -> bool {
    value.chars().count() <= maximum_chars && !value.chars().any(char::is_control)
}

const LEGACY_PLAN_REFUSAL_CODE: &str = "request.plan_refused";

fn valid_unrecognized_problem(document: &ProblemDocument) -> bool {
    // The historical plan refusal already has generic fallback semantics.
    (document.code == LEGACY_PLAN_REFUSAL_CODE
        || (document.code.len() <= 128
            && document.code.contains('.')
            && document.code.split('.').all(|segment| {
                let mut bytes = segment.bytes();
                bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
                    && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            })))
        // Retired registered codes do not get the unknown problem fallback.
        && !matches!(
            document.code.as_str(),
            "action.evidence_failed"
                | "action.guard_failed"
                | "action.handler_failed"
                | "external_view.incomplete"
                | "ingestion.chunk_mismatch"
                | "ingestion.profile_mismatch"
                | "ingestion.receipt_erased"
                | "ingestion.run_blocked"
                | "ingestion.run_not_open"
                | "proposal.review_result_mismatch"
                | "proposal.submission_expired"
                | "query.cursor_invalid"
                | "query.filter_required"
                | "request.access_reason_required"
                | "resource.not_found"
                | "runtime.field_encryption.unavailable"
                | "runtime.not_ready"
                | "statistical_dataset.domain_violation"
                | "statistical_dataset.release_refused"
                | "statistical_dataset.version_conflict"
                | "statistical_dataset.version_withdrawn"
                | "unsupported.media_type"
        )
        && valid_problem_text(&document.type_uri, 256)
        && document.type_uri
            == format!(
                "https://id.registrystack.org/problems/registry-breg/{}",
                document.code.replace('.', "/")
            )
        && url::Url::parse(&document.type_uri).is_ok_and(|uri| uri.as_str() == document.type_uri)
}

fn valid_statistics_refusal_code(value: &str) -> bool {
    matches!(
        value,
        "period-not-ended"
            | "before-first-period"
            | "provisional-after-final"
            | "already-withdrawn"
            | "negative-value"
            | "code-removed-from-list"
            | "period-served-by-earlier-series"
            | "code-outside-period-list"
    )
}

fn valid_statistics_reason_code(value: &str) -> bool {
    matches!(
        value,
        "computation-error" | "source-data-error" | "disclosure-risk"
    )
}

/// The closed forms a Base Registry Engine problem location takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BRegProblemPath {
    AttachmentSlot,
    EvidenceAlias,
    ActionInputField,
    FieldRuleField,
    ActionRequest,
    StatisticalDimension,
    /// A Record or ingestion body member.
    RecordRequest,
    /// A fixed request body member, including lookup `values` refused when
    /// the selector takes its values from a verified claim.
    RequestMember,
    /// The `Idempotency-Key`, batch `If-Match`, or source-change `Content-Type` header.
    Header,
    /// A fixed query parameter name such as `$select`.
    QueryParameter,
}

impl BRegProblemPath {
    fn permits(self, code: BRegProblemCode) -> bool {
        match self {
            Self::AttachmentSlot => matches!(
                code,
                BRegProblemCode::RequestInvalid
                    | BRegProblemCode::AttachmentRequired
                    | BRegProblemCode::AttachmentNotAllowed
                    | BRegProblemCode::AttachmentDocumentType
                    | BRegProblemCode::AttachmentVerificationPending
                    | BRegProblemCode::AttachmentVerificationRejected
            ),
            Self::EvidenceAlias => code == BRegProblemCode::ActionEvidenceFailed,
            Self::ActionInputField => matches!(
                code,
                BRegProblemCode::ActionRefused | BRegProblemCode::RequestInvalid
            ),
            Self::FieldRuleField => code == BRegProblemCode::FieldRuleFailed,
            Self::ActionRequest | Self::RecordRequest | Self::RequestMember | Self::Header => {
                matches!(
                    code,
                    BRegProblemCode::RequestInvalid | BRegProblemCode::IdempotencyKeyInvalid
                )
            }
            Self::StatisticalDimension => {
                code == BRegProblemCode::StatisticalDatasetDomainViolation
            }
            Self::QueryParameter => code == BRegProblemCode::QueryInvalid,
        }
    }
}

/// The BReg-owned members of one problem document, checked around the shared
/// parsing of its common members.
struct BRegProblemExtensions {
    declared_field: bool,
    constraint: Option<Box<BRegConstraintViolation>>,
    rule: Option<BRegRefusalCode>,
    field_rule_constraint: Option<Box<BRegFieldRuleConstraint>>,
    field_path: Option<(BRegProblemPath, BRegProblemFieldPath)>,
    refusal_code: Option<BRegRefusalCode>,
    reason_code: Option<BRegRefusalCode>,
    guard_reason: Option<BRegRefusalCode>,
}

/// BReg owns paired field locations, problem locations, and the declared code an
/// immediate-action refusal names. The platform parser owns the six required
/// common members and bounded optional `fieldPath`; BReg pins each retained
/// location to its closed product grammar and compatible problem code. Future
/// object members are ignored, and an unrecognized code retains no extension
/// semantics. Duplicate keys are refused before either projection.
fn parse_breg_problem(body: &[u8]) -> Result<(ProblemDocument, BRegProblemExtensions), ()> {
    if body.is_empty() || body.len() > MAXIMUM_PROBLEM_BYTES {
        return Err(());
    }
    let serde_json::Value::Object(mut object) = crate::strict_json::from_slice(body)? else {
        return Err(());
    };
    let problem_code = object
        .get("code")
        .and_then(serde_json::Value::as_str)
        .and_then(|code| {
            BRegProblemCode::ALL
                .into_iter()
                .find(|candidate| code == candidate.code())
        });
    if problem_code.is_none() {
        object.retain(|key, _| {
            matches!(
                key.as_str(),
                "type" | "title" | "status" | "detail" | "code" | "traceId"
            )
        });
    }
    let (constraint, field_rule_constraint) =
        if problem_code == Some(BRegProblemCode::FieldRuleFailed) {
            (None, parse_field_rule_constraint(&mut object)?)
        } else {
            if object.contains_key("constraint") {
                return Err(());
            }
            (parse_constraint_violation(&mut object)?, None)
        };
    let rule = match object.remove("rule") {
        None => None,
        Some(Value::String(value)) if valid_field_rule_kind(&value) => {
            Some(BRegRefusalCode::parse(&value).ok_or(())?)
        }
        _ => return Err(()),
    };
    let declared_field = match (object.remove("recordType"), object.remove("fieldId")) {
        (None, None) => false,
        (Some(serde_json::Value::String(entity)), Some(serde_json::Value::String(field)))
            if [&entity, &field]
                .into_iter()
                .all(|id| valid_problem_identifier(id)) =>
        {
            true
        }
        _ => return Err(()),
    };
    match (object.remove("atField"), object.remove("notAfterField")) {
        (None, None) => {}
        (Some(Value::String(at_field)), Some(Value::String(not_after_field)))
            if problem_code == Some(BRegProblemCode::RequestInvalid)
                && valid_problem_identifier(&at_field)
                && valid_problem_identifier(&not_after_field) => {}
        _ => return Err(()),
    }
    let refusal_code = match object.remove("refusalCode") {
        None => None,
        Some(serde_json::Value::String(code)) => Some(BRegRefusalCode::parse(&code).ok_or(())?),
        _ => return Err(()),
    };
    let reason_code = match object.remove("reasonCode") {
        None => None,
        Some(serde_json::Value::String(code)) => Some(BRegRefusalCode::parse(&code).ok_or(())?),
        _ => return Err(()),
    };
    let guard_reason = match object.remove("guardReason") {
        None => None,
        Some(Value::String(code)) if crate::error::valid_guard_reason(&code) => {
            Some(BRegRefusalCode::parse(&code).ok_or(())?)
        }
        _ => return Err(()),
    };
    object.retain(|key, _| {
        matches!(
            key.as_str(),
            "type" | "title" | "status" | "detail" | "code" | "traceId" | "fieldPath"
        )
    });
    let common = serde_json::to_vec(&object).map_err(|_| ())?;
    let (document, common_field_path) =
        ProblemDocument::parse_with_field_path(&common, MAXIMUM_PROBLEM_BYTES).map_err(|_| ())?;
    let field_path = match common_field_path.as_deref() {
        Some(path) => Some((
            breg_problem_path(path).ok_or(())?,
            BRegProblemFieldPath::from_validated(path),
        )),
        None => None,
    };
    Ok((
        document,
        BRegProblemExtensions {
            declared_field,
            constraint,
            rule,
            field_rule_constraint,
            field_path,
            refusal_code,
            reason_code,
            guard_reason,
        },
    ))
}

fn valid_problem_identifier(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 128 && !value.chars().any(char::is_control)
}

fn valid_field_rule_kind(value: &str) -> bool {
    matches!(
        value,
        "pattern" | "required-when" | "allowed-when" | "compare" | "int-range" | "vocabulary"
    )
}

fn parse_field_rule_constraint(
    object: &mut serde_json::Map<String, Value>,
) -> Result<Option<Box<BRegFieldRuleConstraint>>, ()> {
    let Some(value) = object.remove("constraint") else {
        return Ok(None);
    };
    let Value::Object(mut map) = value else {
        return Err(());
    };
    let required_id = |map: &mut serde_json::Map<String, Value>, key| match map.remove(key) {
        Some(Value::String(value)) if valid_problem_identifier(&value) => Ok(value),
        _ => Err(()),
    };
    let optional_id = |map: &mut serde_json::Map<String, Value>, key| match map.remove(key) {
        None => Ok(None),
        Some(Value::String(value)) if valid_problem_identifier(&value) => Ok(Some(value)),
        _ => Err(()),
    };
    let record_type = required_id(&mut map, "recordType")?;
    let constraint_id = required_id(&mut map, "constraintId")?;
    let field = optional_id(&mut map, "field")?;
    let left = optional_id(&mut map, "left")?;
    let right = optional_id(&mut map, "right")?;
    if !map.is_empty() || left.is_some() != right.is_some() {
        return Err(());
    }
    Ok(Some(Box::new(BRegFieldRuleConstraint {
        record_type,
        constraint_id,
        field,
        left,
        right,
    })))
}

fn parse_constraint_violation(
    object: &mut serde_json::Map<String, Value>,
) -> Result<Option<Box<BRegConstraintViolation>>, ()> {
    let members = ["constraintId", "constraintKind", "left", "right", "field"];
    if !members.iter().any(|key| object.contains_key(*key)) {
        return Ok(None);
    }
    let declared_id = |object: &mut serde_json::Map<String, Value>, key| match object.remove(key) {
        Some(Value::String(value))
            if !value.is_empty()
                && value.chars().count() <= 128
                && !value.chars().any(char::is_control) =>
        {
            Ok(value)
        }
        _ => Err(()),
    };
    let record_type = declared_id(object, "recordType")?;
    let constraint_id = declared_id(object, "constraintId")?;
    let kind = object.remove("constraintKind").ok_or(())?;
    let constraint = match kind.as_str() {
        Some("compare") => BRegConstraintViolation::Compare {
            record_type,
            constraint_id,
            left: declared_id(object, "left")?,
            right: declared_id(object, "right")?,
        },
        Some("int-range") => BRegConstraintViolation::IntRange {
            record_type,
            constraint_id,
            field: declared_id(object, "field")?,
        },
        Some("vocabulary") => BRegConstraintViolation::Vocabulary {
            record_type,
            constraint_id,
            field: declared_id(object, "field")?,
        },
        _ => return Err(()),
    };
    if ["left", "right", "field", "fieldId"]
        .iter()
        .any(|key| object.contains_key(*key))
    {
        return Err(());
    }
    Ok(Some(Box::new(constraint)))
}

fn breg_problem_path(path: &str) -> Option<BRegProblemPath> {
    if let Some(rest) = path.strip_prefix("/attachments/") {
        return match rest.split_once('/') {
            None if valid_breg_identifier(rest) => Some(BRegProblemPath::AttachmentSlot),
            Some((slot, "contentType" | "sha256" | "content")) if valid_breg_identifier(slot) => {
                Some(BRegProblemPath::ActionRequest)
            }
            _ => None,
        };
    }
    if valid_evidence_problem_path(path) {
        return Some(BRegProblemPath::EvidenceAlias);
    }
    if valid_action_input_problem_path(path) {
        return Some(BRegProblemPath::ActionInputField);
    }
    if valid_action_request_problem_path(path) {
        return Some(BRegProblemPath::ActionRequest);
    }
    if valid_statistical_dimension_problem_path(path) {
        return Some(BRegProblemPath::StatisticalDimension);
    }
    if matches!(
        path,
        "/values"
            | "/selector"
            | "/submissionVersion"
            | "/effectDigest"
            | "/reason"
            | "/status"
            | "/expected"
            | "/expected/actionId"
            | "/expected/subject"
            | "/expected/subject/source"
            | "/expected/subject/subjectType"
            | "/expected/subject/id"
            | "/expected/subject/version"
            | "/expected/subject/digest"
            | "/expected/contract"
            | "/expected/contract/id"
            | "/expected/contract/revision"
            | "/expected/contract/schemaDigest"
            | "/requestId"
            | "/taskId"
            | "/taskRevision"
            | "/policy"
            | "/purpose"
            | "/fields"
            | "/projection"
            | "/type"
            | "/eventId"
            | "/resultId"
            | "/completedAt"
    ) {
        return Some(BRegProblemPath::RequestMember);
    }
    if matches!(path, "Idempotency-Key" | "If-Match" | "Content-Type") {
        return Some(BRegProblemPath::Header);
    }
    if BREG_QUERY_PARAMETERS.contains(&path) || valid_statistics_dimension_parameter(path) {
        return Some(BRegProblemPath::QueryParameter);
    }
    if valid_record_request_problem_path(path) {
        return Some(BRegProblemPath::RecordRequest);
    }
    path.strip_prefix('/')
        .filter(|segment| valid_api_problem_segment(segment))
        .map(|_| BRegProblemPath::FieldRuleField)
}

/// The fixed query parameters a `query.invalid` refusal may name.
const BREG_QUERY_PARAMETERS: [&str; 30] = [
    "$select",
    "$filter",
    "$orderby",
    "$count",
    "bbox",
    "f",
    "accessProfile",
    "asOf",
    "snapshot",
    "validAt",
    "from",
    "to",
    "status",
    "limit",
    "id",
    "include",
    "actions",
    "action",
    "owner",
    "state",
    "turn",
    "pendingManualApplication",
    "target",
    "cursor",
    "inputDigest",
    "query",
    "table",
    "measure",
    "dimension",
    "definitionDigest",
];

/// `dimension.{field}`, a statistics cell selection on one declared
/// dimension, for a field id of at most 64 bytes.
fn valid_statistics_dimension_parameter(path: &str) -> bool {
    path.strip_prefix("dimension.")
        .is_some_and(|field| field.len() <= 64 && valid_breg_identifier(field))
}

fn valid_statistical_dimension_problem_path(path: &str) -> bool {
    let Some(path) = path.strip_prefix("statisticalDatasets[id=") else {
        return false;
    };
    let Some((dataset, dimension)) = path.split_once("].dimensions[id=") else {
        return false;
    };
    let Some(dimension) = dimension.strip_suffix(']') else {
        return false;
    };
    valid_breg_identifier(dataset) && valid_breg_identifier(dimension)
}

/// A record request location: a create body's `/data` member or one of its API
/// names, a JSON Patch operation or one of its members, a batch item or
/// member, or a fixed ingestion run or chunk member.
fn valid_record_request_problem_path(path: &str) -> bool {
    if path.len() > 256 {
        return false;
    }
    if matches!(
        path,
        "/ids"
            | "/items"
            | "/changeContext"
            | "/operation"
            | "/profileId"
            | "/packageRevision"
            | "/schemaFingerprint"
            | "/inputDigest"
            | "/inputLength"
            | "/itemCount"
            | "/chunkCount"
            | "/chunkAlgorithmVersion"
            | "/chunkIndex"
            | "/digest"
            | "/prefixDigest"
    ) {
        return true;
    }
    let Some(remainder) = path.strip_prefix('/') else {
        return false;
    };
    let segments = remainder.split('/').collect::<Vec<_>>();
    match segments.as_slice() {
        ["items", index, rest @ ..] if valid_problem_index(index) => match rest {
            [] | ["operation" | "recordId" | "ifMatch" | "patch"] => true,
            ["patch", operation, member @ ..] => valid_patch_problem_path(operation, member),
            data => valid_data_problem_path(data),
        },
        [operation, member @ ..] if valid_problem_index(operation) => {
            valid_patch_problem_path(operation, member)
        }
        data => valid_data_problem_path(data),
    }
}

fn valid_data_problem_path(segments: &[&str]) -> bool {
    match segments {
        ["data"] => true,
        ["data", name] => valid_api_problem_segment(name),
        _ => false,
    }
}

fn valid_patch_problem_path(index: &str, member: &[&str]) -> bool {
    valid_problem_index(index) && matches!(member, [] | ["op" | "path" | "value"])
}

fn valid_problem_index(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 5
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn valid_evidence_problem_path(path: &str) -> bool {
    let Some(alias) = path.strip_prefix("/evidence/") else {
        return false;
    };
    let mut bytes = alias.bytes();
    alias.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

/// An action input is located by its public API name, which the package
/// declares as a bounded lower camelCase identifier.
fn valid_action_input_problem_path(path: &str) -> bool {
    let Some(name) = path.strip_prefix("/input/") else {
        return false;
    };
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_alphanumeric())
}

fn valid_action_request_problem_path(path: &str) -> bool {
    if matches!(
        path,
        "" | "/input"
            | "/preconditions"
            | "/targetInput"
            | "/attachments"
            | "/text"
            | "/through"
            | "/additions"
            | "/formEntries"
    ) {
        return true;
    }
    let Some(remainder) = path.strip_prefix("/preconditions/") else {
        return false;
    };
    let mut segments = remainder.split('/');
    let Some(name) = segments.next() else {
        return false;
    };
    let suffix = segments.next();
    segments.next().is_none()
        && suffix.is_none_or(|value| value == "ifMatch")
        && valid_api_problem_segment(name)
}

fn valid_api_problem_segment(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_alphanumeric())
}

fn body_failure(status: u16, trace_id: TraceId) -> BaseRegistryClientError {
    BaseRegistryClientError::protocol(status, BRegProtocolFailure::Body, Some(trace_id))
}

fn etag_failure(status: StatusCode, trace_id: TraceId) -> BaseRegistryClientError {
    BaseRegistryClientError::protocol(
        status.as_u16(),
        BRegProtocolFailure::EntityTag,
        Some(trace_id),
    )
}

fn problem_failure(status: StatusCode, trace_id: TraceId) -> BaseRegistryClientError {
    BaseRegistryClientError::protocol(
        status.as_u16(),
        BRegProtocolFailure::Problem,
        Some(trace_id),
    )
}

#[cfg(test)]
#[tokio::test]
async fn actor_statement_headers_are_sensitive_on_the_authorized_request() {
    let config = BaseRegistryClientConfig::new_without_peer_policy(
        "https://example.invalid/".parse().unwrap(),
    )
    .with_token_provider(std::sync::Arc::new(
        StaticToken::new("fixture-service").unwrap(),
    ));
    let statement = BRegActorStatement::new(Uuid::from_u128(1), "actor")
        .unwrap()
        .with_run("run", "step", 1)
        .unwrap();
    let client = BaseRegistryClient::new(config)
        .unwrap()
        .with_actor_statement(statement)
        .unwrap();
    let builder = client.transport.http.get(client.config.base_url.clone());
    let request = client
        .authorize(builder, Credential::Optional)
        .await
        .unwrap()
        .build()
        .unwrap();
    for name in [
        "registry-acting-for",
        "registry-acting-for-actor",
        "registry-run-id",
        "registry-run-step",
        "registry-run-attempt",
    ] {
        assert!(request.headers()[name].is_sensitive(), "{name}");
    }
}

#[cfg(test)]
mod ask_field_paths {
    use super::{breg_problem_path, BRegProblemCode};

    #[test]
    fn answer_problem_locations_name_only_the_fixed_body_members() {
        assert!(super::valid_action_request_problem_path("/text"));
        assert!(super::valid_action_request_problem_path("/additions"));
        assert!(!super::valid_action_request_problem_path(
            "/additions/private-file"
        ));
    }

    #[test]
    fn only_the_attachment_slot_can_carry_an_attachment_problem() {
        let slot = format!("/attachments/a_1-{}", "b".repeat(60));
        for suffix in ["", "/contentType", "/sha256", "/content"] {
            let path = format!("{slot}{suffix}");
            let category = breg_problem_path(&path).unwrap_or_else(|| panic!("{path}"));
            assert!(category.permits(BRegProblemCode::RequestInvalid), "{path}");
            for code in [
                BRegProblemCode::AttachmentRequired,
                BRegProblemCode::AttachmentNotAllowed,
                BRegProblemCode::AttachmentDocumentType,
                BRegProblemCode::AttachmentVerificationPending,
                BRegProblemCode::AttachmentVerificationRejected,
            ] {
                assert_eq!(category.permits(code), suffix.is_empty(), "{path}");
            }
        }
        assert!(breg_problem_path(&format!("{slot}b")).is_none());
    }
}

#[cfg(test)]
mod query_field_paths {
    use super::{breg_problem_path, BRegProblemCode, BRegProblemPath};

    #[test]
    fn query_problems_admit_only_current_paging_locations() {
        for path in [
            "limit",
            "cursor",
            "id",
            "include",
            "f",
            "query",
            "status",
            "inputDigest",
            "$select",
            "table",
            "definitionDigest",
        ] {
            let category = breg_problem_path(path).unwrap_or_else(|| panic!("{path}"));
            assert!(
                matches!(category, BRegProblemPath::QueryParameter),
                "{path}"
            );
            assert!(category.permits(BRegProblemCode::QueryInvalid), "{path}");
            assert!(!category.permits(BRegProblemCode::RequestInvalid), "{path}");
        }
        for path in ["$top", "$skiptoken", "top", "after", "unknownCanary"] {
            assert!(breg_problem_path(path).is_none(), "{path}");
        }
    }
}

#[cfg(test)]
mod problem_budget_tests {
    use super::*;
    use axum::{
        http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
        routing::get,
        Router,
    };

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn padded_filter_required_problem(target_bytes: usize) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec(&serde_json::json!({
            "type": BRegProblemCode::QueryFilterRequired.type_uri(),
            "title": BRegProblemCode::QueryFilterRequired.title(),
            "status": BRegProblemCode::QueryFilterRequired.status(),
            "detail": BRegProblemCode::QueryFilterRequired.detail(),
            "code": BRegProblemCode::QueryFilterRequired.code(),
            "traceId": TRACE_ID,
            "requiredFilters": [
                {"fields": ["familyName", "nationalId"], "minimumLength": 4},
                {"fields": ["homeJurisdiction"]}
            ],
        }))
        .expect("compact query.filter-required Problem serializes");
        if target_bytes < bytes.len() {
            return Err(format!(
                "target size {target_bytes} is smaller than compact problem ({} bytes)",
                bytes.len()
            ));
        }
        bytes.resize(target_bytes, b' ');
        Ok(bytes)
    }

    async fn serve_problem(body: Vec<u8>) -> BaseRegistryClientError {
        let app = Router::new().route(
            "/v1/records/people",
            get(move || {
                let body = body.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, PROBLEM_MEDIA_TYPE.parse().unwrap());
                    headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());
                    headers.insert("traceparent", TRACEPARENT.parse().unwrap());
                    (StatusCode::BAD_REQUEST, headers, body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client =
            BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(url))
                .unwrap();
        let error = client
            .list_records("people", &BRegListRequest::default())
            .await
            .expect_err("400 query.filter-required is returned as an error");
        task.abort();
        error
    }

    #[tokio::test]
    async fn client_accepts_largest_valid_8_kib_problem_and_refuses_larger_transport_body() {
        assert!(
            padded_filter_required_problem(100).is_err(),
            "target smaller than compact Problem must fail cleanly"
        );

        let admitted = padded_filter_required_problem(8 * 1024).expect("8 KiB problem builds");
        assert_eq!(admitted.len(), 8 * 1024);
        let error = serve_problem(admitted).await;
        assert!(
            matches!(
                error,
                BaseRegistryClientError::Problem {
                    status: 400,
                    code: BRegProblemCode::QueryFilterRequired,
                    ..
                }
            ),
            "expected 400 query.filter-required Problem, got {error:?}"
        );

        let oversized =
            padded_filter_required_problem(8 * 1024 + 1).expect("8 KiB + 1 problem builds");
        assert_eq!(oversized.len(), 8 * 1024 + 1);
        let transport_error = serve_problem(oversized).await;
        assert_eq!(
            transport_error,
            BaseRegistryClientError::Transport {
                kind: TransportKind::ResponseTooLarge,
            }
        );
    }
}
