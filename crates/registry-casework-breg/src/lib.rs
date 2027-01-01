// SPDX-License-Identifier: Apache-2.0
//! Read-only native Proposal context and authenticated group membership. No source writes.
mod config;
mod group;
pub use group::{BregGroupBinding, GroupObservation, GroupReader};
mod served;
use async_trait::async_trait;
pub use config::*;
use registry_breg_client::{
    BRegProposalReviewBinding, BRegProposalReviewContextContract, BRegProposalReviewDocument,
    BRegProposalReviewSubject, BRegProposalTaskContextBinding, BRegProposalTaskContextIdentity,
    BRegProposalTaskContextRequest, BaseRegistryClient, BaseRegistryClientError, BearerToken,
};
use registry_casework_core::*;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::{
    ExchangeAuthorization, ExchangeContext, PrivateKeyJwt, PrivateKeyJwtConfig, SubjectTokenType,
    TokenProvider, UpstreamSubjectToken,
};
pub use served::{unserved_capabilities, SERVED_CAPABILITIES};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use url::Url;
use zeroize::Zeroizing;

/// Bounded lifetime for cached service-identity BReg metadata bindings
/// (`service_status` and `task_grant_context`). A cached binding selects what
/// may be read and is refreshed at most every 10 s, or as soon as an error or
/// validation refusal evicts it. Every document is still checked against the
/// exported contract. Caller-scoped human/delegated
/// display reads never use this cache.
const SERVICE_BINDING_CACHE_TTL: Duration = Duration::from_secs(10);

/// Maximum distinct compiled task-projection schemas retained per provider.
const MAXIMUM_CACHED_TASK_SCHEMAS: usize = 64;

struct CachedBinding<T> {
    binding: T,
    expires_at: Instant,
}

// Keys enter only after an exact caller-filtered metadata match. The set is
// therefore bounded by configured ReviewPolicy IDs crossed with BReg profiles
// that expose this Action's get-review-context grant. It never evicts, so a
// recreated provider cannot repeat an already emitted process-lifetime warning.
static SOURCE_PROJECTION_WARNINGS: OnceLock<Mutex<BTreeSet<(String, String)>>> = OnceLock::new();

struct DelegatedDisplayExchange {
    scopes: usize,
    generation: String,
    /// The exchanging client, built once per provider. Every delegated read
    /// shares its key probe and HTTP connection pool to the token endpoint,
    /// and still performs its own exchange: an exchange never reads or
    /// replaces this client's token cache.
    exchange: Arc<PrivateKeyJwt>,
    actor: Arc<PrivateKeyJwt>,
}

impl DelegatedDisplayExchange {
    #[allow(clippy::too_many_arguments)]
    fn new(
        token_endpoint: Url,
        client_id: String,
        key: PrivateJwk,
        assertion_audience: String,
        resource: String,
        scopes: Vec<String>,
        generation: String,
    ) -> Result<Self, ReviewContextError> {
        config::check_exchange_values(&resource, &scopes, &generation)
            .map_err(|_| ReviewContextError::Invalid)?;
        let actor = Arc::new(
            PrivateKeyJwt::new(Self::client_config(
                &token_endpoint,
                &client_id,
                &key,
                &assertion_audience,
            ))
            .map_err(|_| ReviewContextError::Invalid)?,
        );
        let exchange = Arc::new(
            PrivateKeyJwt::new(
                Self::client_config(&token_endpoint, &client_id, &key, &assertion_audience)
                    .with_resource(resource)
                    .with_scopes(scopes.iter().cloned()),
            )
            .map_err(|_| ReviewContextError::Invalid)?,
        );
        Ok(Self {
            scopes: scopes.len(),
            generation,
            exchange,
            actor,
        })
    }

    fn client_config(
        token_endpoint: &Url,
        client_id: &str,
        key: &PrivateJwk,
        assertion_audience: &str,
    ) -> PrivateKeyJwtConfig {
        PrivateKeyJwtConfig::new(token_endpoint.clone(), client_id, key.clone())
            .with_attempt_timeout(Duration::from_secs(30))
            .with_connect_timeout(Duration::from_secs(10))
            .with_audience(assertion_audience)
    }

    async fn bearer(
        &self,
        credential: EphemeralCredential<'_>,
        context: &DelegatedCredentialContext,
    ) -> Result<BearerToken, ReviewContextError> {
        let exchange_context = ExchangeContext::first_party(
            context.issuer(),
            context.subject(),
            context.audience(),
            self.generation.clone(),
            context.expires_at(),
        )
        .map_err(|_| ReviewContextError::Denied)?;
        let subject = UpstreamSubjectToken::new(
            credential.expose(),
            SubjectTokenType::AccessToken,
            context.expires_at(),
        )
        .map_err(|_| ReviewContextError::Denied)?;
        ExchangeAuthorization::upstream(
            Arc::clone(&self.exchange),
            exchange_context,
            subject,
            Some(Arc::clone(&self.actor)),
        )
        .map_err(|_| ReviewContextError::Unavailable)?
        .bearer_token()
        .await
        .map_err(|_| ReviewContextError::Unavailable)
    }
}

impl std::fmt::Debug for DelegatedDisplayExchange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DelegatedDisplayExchange")
            .field("resource", &"<configured>")
            .field("scopes", &self.scopes)
            .field("generation", &"<configured>")
            .finish_non_exhaustive()
    }
}

pub struct BregContextProvider {
    id: String,
    review_policy_ids: Vec<String>,
    export: BregContextExport,
    export_schema: OnceLock<Option<jsonschema::JSONSchema>>,
    task_schemas: Mutex<BTreeMap<Vec<String>, Arc<jsonschema::JSONSchema>>>,
    client: BaseRegistryClient,
    session_reads: Option<(BaseRegistryClient, String)>,
    status_profile: String,
    status_binding_cache: Mutex<Option<CachedBinding<BRegProposalReviewBinding>>>,
    task_grant_profile: Option<String>,
    task_grant_binding_cache: Mutex<Option<CachedBinding<BRegProposalTaskContextBinding>>>,
    delegated_display_exchange: Option<DelegatedDisplayExchange>,
    service_reads: ServiceReads,
}
impl BregContextProvider {
    pub fn new(
        id: String,
        export: BregContextExport,
        client: BaseRegistryClient,
        status_profile: String,
    ) -> Result<Self, ReviewContextError> {
        export.check()?;
        if id.is_empty() || status_profile.is_empty() {
            return Err(ReviewContextError::Invalid);
        }
        Ok(Self {
            service_reads: ServiceReads::new(&export.source_namespace),
            review_policy_ids: Vec::new(),
            id,
            export,
            export_schema: OnceLock::new(),
            task_schemas: Mutex::new(BTreeMap::new()),
            client,
            session_reads: None,
            status_profile,
            status_binding_cache: Mutex::new(None),
            task_grant_profile: None,
            task_grant_binding_cache: Mutex::new(None),
            delegated_display_exchange: None,
        })
    }
    /// Attach the compiled review policies that select this context provider.
    #[must_use]
    pub fn with_review_policy_ids(mut self, review_policy_ids: Vec<String>) -> Self {
        self.review_policy_ids = review_policy_ids;
        self
    }
    fn with_delegated_display_exchange(mut self, exchange: DelegatedDisplayExchange) -> Self {
        self.delegated_display_exchange = Some(exchange);
        self
    }
    fn with_session_reads(mut self, client: BaseRegistryClient, profile: String) -> Self {
        self.session_reads = Some((client, profile));
        self
    }

    fn human_client(&self, profile: &str) -> Result<&BaseRegistryClient, ReviewContextError> {
        match &self.session_reads {
            Some((client, configured)) if configured == profile => Ok(client),
            Some(_) => Err(ReviewContextError::Denied),
            None => Ok(&self.client),
        }
    }
    pub fn with_task_grant_profile(mut self, profile: String) -> Result<Self, ReviewContextError> {
        if !registry_casework_core::valid_profile_identifier(&profile)
            || profile == self.status_profile
        {
            return Err(ReviewContextError::Invalid);
        }
        self.task_grant_profile = Some(profile);
        Ok(self)
    }
    async fn read(
        &self,
        client: &BaseRegistryClient,
        identity: &ReviewContextIdentity,
        profile: &str,
        display: bool,
    ) -> Result<BRegProposalReviewDocument, ReviewContextError> {
        self.validate_identity(identity)?;
        let binding = self.read_binding(client, profile, display).await?;
        self.read_bound(client, identity, &binding, display, false)
            .await
    }

    fn validate_identity(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<(), ReviewContextError> {
        if identity.contract != self.export.contract
            || identity.subject.source != self.export.source_namespace
            || identity.subject.subject_type != "proposal"
        {
            return Err(ReviewContextError::ContractChanged);
        }
        Ok(())
    }

    async fn read_binding(
        &self,
        client: &BaseRegistryClient,
        profile: &str,
        display: bool,
    ) -> Result<BRegProposalReviewBinding, ReviewContextError> {
        // Only the display carries the credential of the reader.
        let metadata = source_metadata(client, profile, |error| {
            if display {
                map_error(error)
            } else {
                self.service_reads.map_error(error)
            }
        })
        .await?;
        // Current caller-visible metadata selects only the exact purpose and action.
        // The reply binds the exported context contract, independently of unrelated
        // changes to the registry package.
        if display {
            let binding = metadata
                .select_proposal_review_context(profile, &self.export.action_id)
                .map_err(|_| ReviewContextError::Concealed)?;
            if let Some(descriptor) = metadata.proposal_actions().iter().find(|descriptor| {
                descriptor.access_profile() == profile
                    && descriptor.action_identifier() == self.export.action_id
                    && descriptor
                        .operations()
                        .iter()
                        .any(|operation| operation == "get-review-context")
            }) {
                self.warn_on_source_projection_mismatch(
                    descriptor.access_profile(),
                    descriptor.readable_context_fields(),
                );
            }
            Ok(binding)
        } else {
            metadata.select_proposal_review_status(profile, &self.export.action_id)
        }
        .map_err(|_| ReviewContextError::Concealed)
    }

    fn warn_on_source_projection_mismatch(
        &self,
        matched_profile: &str,
        readable_context_fields: &[String],
    ) {
        let Some(required) = self
            .export
            .schema
            .get("required")
            .and_then(serde_json::Value::as_array)
        else {
            return;
        };
        let missing = required
            .iter()
            .filter_map(serde_json::Value::as_str)
            .filter(|name| !readable_context_fields.iter().any(|field| field == name))
            .collect::<Vec<_>>();
        if missing.is_empty() {
            return;
        }

        let warned = SOURCE_PROJECTION_WARNINGS.get_or_init(|| Mutex::new(BTreeSet::new()));
        let mut warned = warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let newly_observed = self
            .review_policy_ids
            .iter()
            .filter(|policy| warned.insert(((*policy).clone(), matched_profile.to_owned())))
            .collect::<Vec<_>>();
        drop(warned);
        if newly_observed.is_empty() {
            return;
        }
        let missing_fields = missing.join(",");
        for policy in newly_observed {
            tracing::warn!(
                source_projection_mismatch = true,
                review_policy = policy.as_str(),
                access_profile = matched_profile,
                action = self.export.action_id.as_str(),
                missing_fields = missing_fields.as_str(),
                "A source profile cannot supply all required display fields. Compare the paired display schema with the Action's readableContextFields."
            );
        }
    }

    async fn read_bound(
        &self,
        client: &BaseRegistryClient,
        identity: &ReviewContextIdentity,
        binding: &BRegProposalReviewBinding,
        display: bool,
        include_answers: bool,
    ) -> Result<BRegProposalReviewDocument, ReviewContextError> {
        if identity.contract != self.export.contract
            || identity.subject.source != self.export.source_namespace
            || identity.subject.subject_type != "proposal"
        {
            return Err(ReviewContextError::ContractChanged);
        }
        let document = if include_answers {
            client
                .read_proposal_review_by_id(binding, &identity.subject.id)
                .await
        } else {
            client
                .read_proposal_review_by_id_without_answers(binding, &identity.subject.id)
                .await
        }
        .map_err(|error| match error {
            // A context reply without the owning closed contract is not
            // the interface this paired provider was authorized to use.
            BaseRegistryClientError::InvalidRequest { .. } if display => {
                ReviewContextError::ContractChanged
            }
            error => map_error(error),
        })?
        .value;
        self.validate_bound(identity, document)
    }

    fn validate_bound(
        &self,
        identity: &ReviewContextIdentity,
        document: BRegProposalReviewDocument,
    ) -> Result<BRegProposalReviewDocument, ReviewContextError> {
        if document.subject.source != identity.subject.source
            || document.subject.subject_type != identity.subject.subject_type
            || document.subject.id != identity.subject.id
            || document.subject.version != identity.subject.version
            || document.subject.digest != identity.subject.digest.as_str()
        {
            return Err(ReviewContextError::BindingMoved);
        }
        if !document.context.contract.as_ref().is_some_and(|contract| {
            contract.id == self.export.contract.id
                && contract.revision == self.export.contract.revision.as_str()
                && contract.schema_digest == self.export.contract.schema_digest.as_str()
        }) {
            return Err(ReviewContextError::ContractChanged);
        }
        Ok(document)
    }

    async fn open_human_display(
        &self,
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
    ) -> Result<DisplayReader, ReviewContextError> {
        let token = BearerToken::new(credential.expose().to_owned())
            .map_err(|_| ReviewContextError::Denied)?;
        let client = self
            .human_client(source_profile_id)?
            .with_bearer_token(token);
        let binding = self.read_binding(&client, source_profile_id, true).await?;
        Ok(DisplayReader { client, binding })
    }

    async fn open_delegated_display(
        &self,
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
        credential_context: &DelegatedCredentialContext,
    ) -> Result<DisplayReader, ReviewContextError> {
        let exchange = self
            .delegated_display_exchange
            .as_ref()
            .ok_or(ReviewContextError::Denied)?;
        let token = exchange.bearer(credential, credential_context).await?;
        let client = self.client.with_bearer_token(token);
        let binding = self.read_binding(&client, source_profile_id, true).await?;
        Ok(DisplayReader { client, binding })
    }

    /// The answer to a batch that needs no source read.
    fn refuse_batch(
        &self,
        identities: &[ReviewContextIdentity],
    ) -> Option<Vec<Result<HumanDisplayObservation, ReviewContextError>>> {
        let error = if identities.len() > 100 {
            ReviewContextError::Invalid
        } else if !identities
            .iter()
            .any(|identity| self.validate_identity(identity).is_ok())
        {
            ReviewContextError::ContractChanged
        } else {
            return None;
        };
        Some(vec![Err(error); identities.len()])
    }

    async fn read_displays(
        &self,
        identities: &[ReviewContextIdentity],
        reader: Result<&DisplayReader, ReviewContextError>,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        let valid = |identity: &ReviewContextIdentity| self.validate_identity(identity).is_ok();
        let ids = identities
            .iter()
            .filter(|identity| valid(identity))
            .map(|identity| identity.subject.id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let documents = match reader {
            Ok(reader) => reader
                .client
                .read_proposal_review_context_batch(&reader.binding, &ids)
                .await
                .map(|reply| {
                    ids.iter()
                        .copied()
                        .zip(reply.value)
                        .collect::<std::collections::BTreeMap<_, _>>()
                })
                .map_err(|error| match error {
                    BaseRegistryClientError::InvalidRequest { .. } => {
                        ReviewContextError::ContractChanged
                    }
                    error => map_error(error),
                }),
            Err(error) => Err(error),
        };
        identities
            .iter()
            .map(|identity| {
                if !valid(identity) {
                    return Err(ReviewContextError::ContractChanged);
                }
                match &documents {
                    Ok(documents) => documents
                        .get(identity.subject.id.as_str())
                        .and_then(|document| document.clone())
                        .ok_or(ReviewContextError::Concealed)
                        .and_then(|document| self.validate_bound(identity, document))
                        .and_then(|document| self.display_observation(identity, document)),
                    Err(error) => Err(*error),
                }
            })
            .collect()
    }

    fn task_projection_schema(
        &self,
        fields: &[String],
    ) -> Result<serde_json::Value, ReviewContextError> {
        let source = self
            .export
            .schema
            .as_object()
            .ok_or(ReviewContextError::Invalid)?;
        let properties = source
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .ok_or(ReviewContextError::Invalid)?;
        let selected = fields
            .iter()
            .map(|field| {
                properties
                    .get(field)
                    .cloned()
                    .map(|definition| (field.clone(), definition))
                    .ok_or(ReviewContextError::ContractChanged)
            })
            .collect::<Result<serde_json::Map<_, _>, _>>()?;
        if selected.len() != fields.len() {
            return Err(ReviewContextError::ContractChanged);
        }
        let mut pending = std::collections::BTreeSet::new();
        collect_definition_references(&serde_json::Value::Object(selected.clone()), &mut pending)?;
        let mut processed = std::collections::BTreeSet::new();
        let mut retained: std::collections::BTreeMap<
            &str,
            serde_json::Map<String, serde_json::Value>,
        > = std::collections::BTreeMap::new();
        while let Some((container, name)) = pending.iter().next().cloned() {
            pending.remove(&(container, name.clone()));
            if !processed.insert((container, name.clone())) {
                continue;
            }
            let definition = source
                .get(container)
                .and_then(serde_json::Value::as_object)
                .and_then(|definitions| definitions.get(&name))
                .cloned()
                .ok_or(ReviewContextError::ContractChanged)?;
            let mut nested = std::collections::BTreeSet::new();
            collect_definition_references(&definition, &mut nested)?;
            pending.extend(
                nested
                    .into_iter()
                    .filter(|reference| !processed.contains(reference)),
            );
            retained
                .entry(container)
                .or_default()
                .insert(name, definition);
        }
        let mut reduced = serde_json::Map::new();
        for keyword in ["$schema", "$id"] {
            if let Some(value) = source.get(keyword) {
                reduced.insert(keyword.to_owned(), value.clone());
            }
        }
        reduced.insert("type".into(), serde_json::json!("object"));
        reduced.insert(
            "additionalProperties".into(),
            serde_json::Value::Bool(false),
        );
        reduced.insert("required".into(), serde_json::json!(fields));
        reduced.insert("properties".into(), serde_json::Value::Object(selected));
        for (container, definitions) in retained {
            reduced.insert(container.to_owned(), serde_json::Value::Object(definitions));
        }
        Ok(serde_json::Value::Object(reduced))
    }
}
impl BregContextProvider {
    fn export_schema(&self) -> Result<&jsonschema::JSONSchema, ReviewContextError> {
        self.export_schema
            .get_or_init(|| {
                jsonschema::JSONSchema::options()
                    .with_draft(jsonschema::Draft::Draft202012)
                    .compile(&self.export.schema)
                    .ok()
            })
            .as_ref()
            .ok_or(ReviewContextError::Invalid)
    }

    fn task_projection_validator(
        &self,
        fields: &[String],
    ) -> Result<Arc<jsonschema::JSONSchema>, ReviewContextError> {
        {
            let cache = self
                .task_schemas
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(validator) = cache.get(fields) {
                return Ok(Arc::clone(validator));
            }
        }
        let schema = self.task_projection_schema(fields)?;
        let validator = Arc::new(
            jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .map_err(|_| ReviewContextError::Invalid)?,
        );
        let mut cache = self
            .task_schemas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= MAXIMUM_CACHED_TASK_SCHEMAS {
            cache.clear();
        }
        cache.insert(fields.to_vec(), Arc::clone(&validator));
        Ok(validator)
    }

    fn cached_status_binding(&self) -> Option<BRegProposalReviewBinding> {
        let now = Instant::now();
        let mut guard = self
            .status_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(entry) if entry.expires_at > now => Some(entry.binding.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    fn store_status_binding(&self, binding: BRegProposalReviewBinding) {
        let mut guard = self
            .status_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(CachedBinding {
            binding,
            expires_at: Instant::now() + SERVICE_BINDING_CACHE_TTL,
        });
    }

    fn clear_status_binding(&self) {
        *self
            .status_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn cached_task_grant_binding(&self) -> Option<BRegProposalTaskContextBinding> {
        let now = Instant::now();
        let mut guard = self
            .task_grant_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(entry) if entry.expires_at > now => Some(entry.binding.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    fn store_task_grant_binding(&self, binding: BRegProposalTaskContextBinding) {
        let mut guard = self
            .task_grant_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(CachedBinding {
            binding,
            expires_at: Instant::now() + SERVICE_BINDING_CACHE_TTL,
        });
    }

    fn clear_task_grant_binding(&self) {
        *self
            .task_grant_binding_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    async fn read_task_grant_binding(
        &self,
        profile: &str,
    ) -> Result<BRegProposalTaskContextBinding, ReviewContextError> {
        let metadata = source_metadata(&self.client, profile, |error| {
            self.service_reads.map_error(error)
        })
        .await?;
        metadata
            .select_proposal_task_grant_context(profile, &self.export.action_id)
            .map_err(|_| ReviewContextError::Concealed)
    }

    fn display_observation(
        &self,
        identity: &ReviewContextIdentity,
        document: BRegProposalReviewDocument,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        let fields = document.context.fields.ok_or(ReviewContextError::Invalid)?;
        let schema = self.export_schema()?;
        if !schema
            .is_valid(&serde_json::to_value(&fields).map_err(|_| ReviewContextError::Invalid)?)
        {
            return Err(ReviewContextError::Invalid);
        }
        let mut answers = std::collections::BTreeMap::new();
        for ask in document.context.asks {
            if let Some(answer) = ask.answer {
                let id = uuid::Uuid::parse_str(&ask.id).map_err(|_| ReviewContextError::Invalid)?;
                let answer = serde_json::from_value(
                    serde_json::to_value(answer).map_err(|_| ReviewContextError::Invalid)?,
                )
                .map_err(|_| ReviewContextError::Invalid)?;
                if answers.insert(id, answer).is_some() {
                    return Err(ReviewContextError::Invalid);
                }
            }
        }
        let display_reference = Some(document.context.reference);
        let office_unread_messages = document
            .context
            .messages
            .as_ref()
            .filter(|thread| {
                thread.reader_side == Some(registry_breg_client::BRegProposalMessageSide::Official)
            })
            .and_then(|thread| std::num::NonZeroU32::new(u32::from(thread.unread)));
        Ok(HumanDisplayObservation {
            additional_forms: document.context.additional_forms,
            office_unread_messages,
            answers,
            messages: document
                .context
                .messages
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| ReviewContextError::Invalid)?,
            identity: identity.clone(),
            reviewable: document.reviewable,
            display_reference,
            fields,
        })
    }
}

#[async_trait]
impl ReviewContextProvider for BregContextProvider {
    fn provider_id(&self) -> &str {
        &self.id
    }
    fn session_read_profile(&self) -> Option<&str> {
        self.session_reads
            .as_ref()
            .map(|(_, profile)| profile.as_str())
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        SERVED_CAPABILITIES
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        // Override every configured service token for this one exact human read.
        let token = BearerToken::new(request.credential.expose().to_owned())
            .map_err(|_| ReviewContextError::Denied)?;
        let client = self
            .human_client(request.source_profile_id)?
            .with_bearer_token(token);
        self.validate_identity(request.identity)?;
        let binding = self
            .read_binding(&client, request.source_profile_id, true)
            .await?;
        let document = self
            .read_bound(
                &client,
                request.identity,
                &binding,
                true,
                request.include_answers,
            )
            .await?;
        self.display_observation(request.identity, document)
    }
    async fn human_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if let Some(refused) = self.refuse_batch(identities) {
            return refused;
        }
        // Metadata is current and caller-visible for this invocation only.
        // Every subject still passes its own current disclosure read.
        let reader = self.open_human_display(source_profile_id, credential).await;
        self.read_displays(identities, reader.as_ref().map_err(|error| *error))
            .await
    }
    fn for_display_page(self: Arc<Self>) -> Option<Arc<dyn ReviewContextProvider>> {
        Some(Arc::new(BregDisplayPage {
            provider: self,
            reader: tokio::sync::OnceCell::new(),
        }))
    }
    async fn delegated_display(
        &self,
        request: DelegatedDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.validate_identity(request.identity)?;
        let exchange = self
            .delegated_display_exchange
            .as_ref()
            .ok_or(ReviewContextError::Denied)?;
        let token = exchange
            .bearer(request.credential, request.credential_context)
            .await?;
        let client = self.client.with_bearer_token(token);
        let document = self
            .read(&client, request.identity, request.source_profile_id, true)
            .await?;
        let mut view = self.display_observation(request.identity, document)?;
        view.answers.clear();
        Ok(view)
    }
    async fn delegated_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
        credential_context: &DelegatedCredentialContext,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if let Some(refused) = self.refuse_batch(identities) {
            return refused;
        }
        let reader = self
            .open_delegated_display(source_profile_id, credential, credential_context)
            .await;
        without_human_only_facts(
            self.read_displays(identities, reader.as_ref().map_err(|error| *error))
                .await,
        )
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.validate_identity(identity)?;
        let (binding, from_cache) = match self.cached_status_binding() {
            Some(binding) => (binding, true),
            None => {
                let binding = self
                    .read_binding(&self.client, &self.status_profile, false)
                    .await?;
                self.store_status_binding(binding.clone());
                (binding, false)
            }
        };
        let complete = match self
            .client
            .read_proposal_review_by_id_without_answers(&binding, &identity.subject.id)
            .await
        {
            Ok(complete) => complete,
            Err(error) => {
                if from_cache {
                    self.clear_status_binding();
                }
                return Err(self.service_reads.map_error(error));
            }
        };
        let document = match self.validate_bound(identity, complete.value) {
            Ok(document) => document,
            Err(error) => {
                if from_cache {
                    self.clear_status_binding();
                }
                return Err(error);
            }
        };
        // A status credential is never used for a display or field projection.
        if document.context.fields.is_some() {
            if from_cache {
                self.clear_status_binding();
            }
            return Err(ReviewContextError::Invalid);
        }
        Ok(ServiceStatusObservation {
            identity: identity.clone(),
            reviewable: document.reviewable,
        })
    }

    async fn task_grant_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        let profile = self
            .task_grant_profile
            .as_deref()
            .ok_or(ReviewContextError::Unsupported)?;
        if request.identity.subject.check().is_err()
            || request.request_id.is_nil()
            || request.task_id.is_nil()
            || request.task_revision < 1
            || request.policy.check().is_err()
            || request.purpose.is_empty()
            || request.purpose.len() > 128
            || request.purpose.chars().any(char::is_control)
            || request.fields.is_empty()
            || request.fields.len() > 128
            || request
                .fields
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != request.fields.len()
        {
            return Err(ReviewContextError::Invalid);
        }
        if request.identity.contract != self.export.contract
            || request.identity.subject.source != self.export.source_namespace
            || request.identity.subject.subject_type != "proposal"
        {
            return Err(ReviewContextError::ContractChanged);
        }
        let validator = self.task_projection_validator(&request.fields)?;
        let cached = self.cached_task_grant_binding().filter(|binding| {
            request
                .fields
                .iter()
                .all(|field| binding.readable_context_fields().contains(field))
        });
        let (binding, from_cache) = match cached {
            Some(binding) => (binding, true),
            None => {
                self.clear_task_grant_binding();
                let binding = self.read_task_grant_binding(profile).await?;
                self.store_task_grant_binding(binding.clone());
                (binding, false)
            }
        };
        if !request
            .fields
            .iter()
            .all(|field| binding.readable_context_fields().contains(field))
        {
            return Err(ReviewContextError::Denied);
        }
        let wire_request = BRegProposalTaskContextRequest {
            expected: BRegProposalTaskContextIdentity {
                action_id: self.export.action_id.clone(),
                subject: BRegProposalReviewSubject {
                    source: request.identity.subject.source.clone(),
                    subject_type: request.identity.subject.subject_type.clone(),
                    id: request.identity.subject.id.clone(),
                    version: request.identity.subject.version.clone(),
                    digest: request.identity.subject.digest.as_str().to_owned(),
                },
                contract: BRegProposalReviewContextContract {
                    id: request.identity.contract.id.clone(),
                    revision: request.identity.contract.revision.as_str().to_owned(),
                    schema_digest: request.identity.contract.schema_digest.as_str().to_owned(),
                },
            },
            request_id: request.request_id,
            task_id: request.task_id,
            task_revision: request.task_revision,
            policy: request.policy.clone(),
            purpose: request.purpose.clone(),
            fields: request.fields.clone(),
        };
        let complete = match self
            .client
            .read_proposal_task_grant_context(&binding, &wire_request)
            .await
        {
            Ok(complete) => complete,
            Err(error) => {
                if from_cache {
                    self.clear_task_grant_binding();
                }
                return Err(self.service_reads.map_error(error));
            }
        };
        let document = match self.validate_bound(&request.identity, complete.value.proposal) {
            Ok(document) => document,
            Err(error) => {
                if from_cache {
                    self.clear_task_grant_binding();
                }
                return Err(error);
            }
        };
        let Some(fields) = document.context.fields else {
            if from_cache {
                self.clear_task_grant_binding();
            }
            return Err(ReviewContextError::Invalid);
        };
        let fields_value = match serde_json::to_value(&fields) {
            Ok(value) => value,
            Err(_) => {
                if from_cache {
                    self.clear_task_grant_binding();
                }
                return Err(ReviewContextError::Invalid);
            }
        };
        if !validator.is_valid(&fields_value) {
            if from_cache {
                self.clear_task_grant_binding();
            }
            return Err(ReviewContextError::Invalid);
        }
        let observed = ServiceContextObservation {
            request: request.clone(),
            reviewable: document.reviewable,
            fields,
        };
        observed.check(request)?;
        Ok(observed)
    }
}

/// The client that carries one caller's bearer, and the metadata it may see.
struct DisplayReader {
    client: BaseRegistryClient,
    binding: BRegProposalReviewBinding,
}

/// The provider for the groups of one page. The first group reads the
/// caller-visible metadata and the others share it. Every subject still passes
/// its own current disclosure read.
struct BregDisplayPage {
    provider: Arc<BregContextProvider>,
    reader: tokio::sync::OnceCell<PageReader>,
}

struct PageReader {
    source_profile_id: String,
    credential: Zeroizing<String>,
    reader: Result<DisplayReader, ReviewContextError>,
}

impl PageReader {
    /// A page serves one caller. Another profile or bearer never reads through
    /// the client that the first one opened.
    fn for_caller(
        &self,
        source_profile_id: &str,
        credential: &str,
    ) -> Result<&DisplayReader, ReviewContextError> {
        if self.source_profile_id != source_profile_id || self.credential.as_str() != credential {
            return Err(ReviewContextError::Denied);
        }
        self.reader.as_ref().map_err(|error| *error)
    }
}

#[async_trait]
impl ReviewContextProvider for BregDisplayPage {
    fn provider_id(&self) -> &str {
        self.provider.provider_id()
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        self.provider.capabilities()
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.provider.human_display(request).await
    }
    async fn human_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if let Some(refused) = self.provider.refuse_batch(identities) {
            return refused;
        }
        let bearer = credential.expose();
        let page = self
            .reader
            .get_or_init(|| async {
                PageReader {
                    source_profile_id: source_profile_id.to_owned(),
                    credential: Zeroizing::new(bearer.to_owned()),
                    reader: self
                        .provider
                        .open_human_display(source_profile_id, EphemeralCredential::new(bearer))
                        .await,
                }
            })
            .await;
        self.provider
            .read_displays(identities, page.for_caller(source_profile_id, bearer))
            .await
    }
    async fn delegated_display(
        &self,
        request: DelegatedDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.provider.delegated_display(request).await
    }
    async fn delegated_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
        credential_context: &DelegatedCredentialContext,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if let Some(refused) = self.provider.refuse_batch(identities) {
            return refused;
        }
        let bearer = credential.expose();
        let page = self
            .reader
            .get_or_init(|| async {
                PageReader {
                    source_profile_id: source_profile_id.to_owned(),
                    credential: Zeroizing::new(bearer.to_owned()),
                    reader: self
                        .provider
                        .open_delegated_display(
                            source_profile_id,
                            EphemeralCredential::new(bearer),
                            credential_context,
                        )
                        .await,
                }
            })
            .await;
        without_human_only_facts(
            self.provider
                .read_displays(identities, page.for_caller(source_profile_id, bearer))
                .await,
        )
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.provider.service_status(identity).await
    }
}

/// A delegated reader receives neither applicant answers nor thread state.
fn without_human_only_facts(
    displays: Vec<Result<HumanDisplayObservation, ReviewContextError>>,
) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
    displays
        .into_iter()
        .map(|display| {
            display.map(|mut observation| {
                observation.answers.clear();
                observation.office_unread_messages = None;
                observation
            })
        })
        .collect()
}

fn collect_definition_references(
    value: &serde_json::Value,
    references: &mut std::collections::BTreeSet<(&'static str, String)>,
) -> Result<(), ReviewContextError> {
    match value {
        serde_json::Value::Object(object) => {
            for member in ["$ref", "$dynamicRef", "$recursiveRef"] {
                if let Some(reference) = object.get(member) {
                    let reference = reference
                        .as_str()
                        .ok_or(ReviewContextError::ContractChanged)?;
                    let (container, tail) = ["$defs", "definitions"]
                        .into_iter()
                        .find_map(|container| {
                            reference
                                .strip_prefix(&format!("#/{container}/"))
                                .map(|tail| (container, tail))
                        })
                        .ok_or(ReviewContextError::ContractChanged)?;
                    let name = tail
                        .split('/')
                        .next()
                        .filter(|name| !name.is_empty())
                        .ok_or(ReviewContextError::ContractChanged)?;
                    let name = decode_json_pointer_segment(name)?;
                    references.insert((container, name));
                }
            }
            for nested in object.values() {
                collect_definition_references(nested, references)?;
            }
        }
        serde_json::Value::Array(values) => {
            for nested in values {
                collect_definition_references(nested, references)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn decode_json_pointer_segment(value: &str) -> Result<String, ReviewContextError> {
    let mut decoded = String::with_capacity(value.len());
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '~' {
            decoded.push(character);
            continue;
        }
        decoded.push(match characters.next() {
            Some('0') => '~',
            Some('1') => '/',
            _ => return Err(ReviewContextError::ContractChanged),
        });
    }
    Ok(decoded)
}
/// The pause between two warnings that one source refuses the sign-in.
const SIGN_IN_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The reads that Casework makes at one source with its own credential.
struct ServiceReads {
    source: String,
    last_warning: Mutex<Option<Instant>>,
}

impl ServiceReads {
    fn new(source: &str) -> Self {
        Self {
            source: source.to_owned(),
            last_warning: Mutex::new(None),
        }
    }

    /// A 401 to one of these reads is about the credential of Casework. It
    /// says nothing about the record or the reader, so the answer is temporary
    /// and never that the record is absent.
    fn map_error(&self, error: BaseRegistryClientError) -> ReviewContextError {
        if !matches!(
            error,
            BaseRegistryClientError::Problem { status: 401, .. }
                | BaseRegistryClientError::UnrecognizedProblem { status: 401, .. }
                | BaseRegistryClientError::Protocol { status: 401, .. }
                | BaseRegistryClientError::GatewayAnswer { status: 401 }
        ) {
            return map_error(error);
        }
        if self.admit_warning(Instant::now()) {
            tracing::warn!(
                source = self.source.as_str(),
                status = 401,
                problem_code = error.problem_code_str(),
                "The source refuses the sign-in of Casework. Its reviews cannot be filed or decided until it accepts the credential. Check the credential of this source in the runtime file and the clients that the source trusts."
            );
        }
        ReviewContextError::Unavailable
    }

    fn admit_warning(&self, now: Instant) -> bool {
        let mut last = self
            .last_warning
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|last| now.saturating_duration_since(last) < SIGN_IN_WARNING_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }
}

/// An error of a read that carries the credential of the reader.
fn map_error(error: BaseRegistryClientError) -> ReviewContextError {
    match error {
        BaseRegistryClientError::GatewayAnswer { status: 401 } => {
            ReviewContextError::SourceAuthorizationExpired
        }
        BaseRegistryClientError::GatewayAnswer { status: 403 | 503 } => {
            ReviewContextError::Unavailable
        }
        BaseRegistryClientError::Problem {
            status: 401 | 403 | 404,
            ..
        }
        | BaseRegistryClientError::UnrecognizedProblem {
            status: 401 | 403 | 404,
            ..
        } => ReviewContextError::Concealed,
        BaseRegistryClientError::Transport { .. } | BaseRegistryClientError::Token(_) => {
            ReviewContextError::Unavailable
        }
        BaseRegistryClientError::Problem {
            status: 409 | 412, ..
        } => ReviewContextError::BindingMoved,
        BaseRegistryClientError::Problem {
            status: 500..=599, ..
        }
        | BaseRegistryClientError::UnrecognizedProblem {
            status: 500..=599, ..
        } => ReviewContextError::Unavailable,
        BaseRegistryClientError::Protocol { .. } | BaseRegistryClientError::DevelopmentPeer => {
            ReviewContextError::Invalid
        }
        _ => ReviewContextError::Invalid,
    }
}

/// Read the metadata `profile` may see.
///
/// Every document read under it is checked against the exported contract's id,
/// revision and schema digest before a field is released, so a source of
/// another build is read as long as its contract is the same. The build
/// version only explains metadata this release cannot read.
async fn source_metadata(
    client: &BaseRegistryClient,
    profile: &str,
    map_error: impl FnOnce(BaseRegistryClientError) -> ReviewContextError,
) -> Result<registry_breg_client::BRegMetadata, ReviewContextError> {
    let (version, metadata) = client
        .registry_contract_and_engine_version(Some(profile))
        .await;
    metadata
        .map(|complete| complete.value)
        .map_err(|error| match (&error, version.as_deref()) {
            (
                BaseRegistryClientError::Protocol { status: 200, .. }
                | BaseRegistryClientError::DevelopmentPeer,
                None,
            ) => ReviewContextError::VersionUnavailable,
            (BaseRegistryClientError::Protocol { status: 200, .. }, Some(version))
                if version != registry_platform_buildinfo::DISPLAY_VERSION =>
            {
                ReviewContextError::VersionMismatch
            }
            _ => map_error(error),
        })
}

#[cfg(test)]
mod version_tests {
    use super::*;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn projection_provider(schema: serde_json::Value) -> BregContextProvider {
        BregContextProvider {
            id: "provider".into(),
            review_policy_ids: vec!["policy".into()],
            export: BregContextExport {
                api_version: DESCRIPTION_API_VERSION.into(),
                kind: DESCRIPTION_KIND.into(),
                source_namespace: "source".into(),
                action_id: "action".into(),
                context_id: "context".into(),
                contract: ReviewContextContract {
                    id: "urn:registry:breg:review-context:source:action:context".into(),
                    revision: ContentDigest::parse(DIGEST).unwrap(),
                    schema_digest: ContentDigest::parse(DIGEST).unwrap(),
                },
                schema,
                schema_bytes: "{}".into(),
            },
            export_schema: OnceLock::new(),
            task_schemas: Mutex::new(BTreeMap::new()),
            client: BaseRegistryClient::new(
                registry_breg_client::BaseRegistryClientConfig::new_without_peer_policy(
                    "http://127.0.0.1/".parse().unwrap(),
                ),
            )
            .unwrap(),
            status_profile: "status".into(),
            status_binding_cache: Mutex::new(None),
            session_reads: None,
            task_grant_profile: None,
            task_grant_binding_cache: Mutex::new(None),
            delegated_display_exchange: None,
            service_reads: ServiceReads::new("source"),
        }
    }

    #[test]
    fn a_refused_sign_in_warns_at_once_and_then_once_a_minute() {
        let reads = ServiceReads::new("source");
        let now = Instant::now();
        for (seconds, admitted) in [(0, true), (1, false), (59, false), (60, true), (61, false)] {
            assert_eq!(
                reads.admit_warning(now + Duration::from_secs(seconds)),
                admitted,
                "{seconds}"
            );
        }
    }

    #[tokio::test]
    async fn delegated_exchange_uses_exact_source_authority() {
        use registry_platform_testing::{
            fixtures, ExchangeProfile, TestActorKind, TestAuthorizationServer, TestClient,
        };
        use serde_json::json;
        use std::{collections::BTreeMap, time::SystemTime};

        const CASEWORK_RESOURCE: &str = "urn:casework:test";
        const BREG_RESOURCE: &str = "urn:breg:test";
        const SOURCE_CLIENT: &str = "casework-source-reader";
        const SOURCE_ACTOR: &str = "00000000-0000-4000-8000-0000000000c7";
        let (source_key, source_public) = fixtures::ed25519_pair();
        let server = TestAuthorizationServer::builder()
            .exchange_profile(ExchangeProfile::IssuerQualifiedActor)
            .client(
                TestClient::new("casework-gateway")
                    .with_resource(CASEWORK_RESOURCE)
                    .with_actor_kind(TestActorKind::Human),
            )
            .client(
                TestClient::new(SOURCE_CLIENT)
                    .with_public_jwk(source_public)
                    .with_resource(BREG_RESOURCE)
                    .with_service_subject(SOURCE_ACTOR)
                    .with_exchange_subject_claim("registry_principal")
                    .with_exchange_subject_claim("registry_purpose")
                    .with_exchange_subject_claim("jurisdiction")
                    .with_exchange_subject_resource(CASEWORK_RESOURCE)
                    .with_exchange_scope_grant(
                        "casework:staff:delegated-read",
                        "registry:proposal:review",
                    ),
            )
            .start()
            .await;
        let expires_at = i64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
            + 60;
        let subject = server.issue_access_token_with_claims(
            "casework-gateway",
            "staff-subject",
            CASEWORK_RESOURCE,
            "casework:staff:delegated-read",
            expires_at,
            BTreeMap::from([
                ("registry_principal".into(), json!("staff-subject")),
                ("registry_purpose".into(), json!("facility-review")),
                ("jurisdiction".into(), json!("zone-a")),
                ("not_allowlisted".into(), json!("must-not-propagate")),
            ]),
        );
        let exchange = DelegatedDisplayExchange::new(
            server.token_endpoint().parse().unwrap(),
            SOURCE_CLIENT.into(),
            source_key,
            server.issuer(),
            BREG_RESOURCE.into(),
            vec!["registry:proposal:review".into()],
            "test-generation".into(),
        )
        .unwrap();
        exchange
            .bearer(
                EphemeralCredential::new(&subject),
                &DelegatedCredentialContext::verified(
                    server.issuer(),
                    "staff-subject".into(),
                    CASEWORK_RESOURCE.into(),
                    expires_at,
                ),
            )
            .await
            .expect("the independently authorized source exchange succeeds");

        let observations = server.exchange_observations();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].client_id, SOURCE_CLIENT);
        assert_eq!(observations[0].resource, BREG_RESOURCE);
        assert_eq!(observations[0].scopes, ["registry:proposal:review"]);
        assert_eq!(observations[0].subject_issuer, server.issuer());
        assert_eq!(
            observations[0].subject_resource.as_deref(),
            Some(CASEWORK_RESOURCE)
        );
        assert_eq!(observations[0].subject, "staff-subject");
        assert_eq!(observations[0].actor_subject.as_deref(), Some(SOURCE_ACTOR));
        assert_eq!(
            observations[0].actor_issuer.as_deref(),
            Some(server.issuer().as_str())
        );
        assert_eq!(
            observations[0].propagated_claims,
            BTreeMap::from([
                ("jurisdiction".into(), json!("zone-a")),
                ("registry_principal".into(), json!("staff-subject")),
                ("registry_purpose".into(), json!("facility-review")),
            ])
        );

        // A later read shares the provider's one exchanging client and still
        // performs a fresh exchange of its own.
        let shared = Arc::clone(&exchange.exchange);
        exchange
            .bearer(
                EphemeralCredential::new(&subject),
                &DelegatedCredentialContext::verified(
                    server.issuer(),
                    "staff-subject".into(),
                    CASEWORK_RESOURCE.into(),
                    expires_at,
                ),
            )
            .await
            .expect("a second delegated read exchanges again");
        assert_eq!(server.exchange_observations().len(), 2);
        assert!(Arc::ptr_eq(&shared, &exchange.exchange));
        assert_eq!(
            Arc::strong_count(&shared),
            2,
            "no exchange context outlives its read or keeps a copy of the client"
        );
    }

    #[test]
    fn delegated_exchange_refuses_ambiguous_authority_configuration() {
        use registry_platform_testing::fixtures;

        let invalid = [
            ("", vec!["registry:proposal:review"], "generation"),
            (
                "urn:breg:test",
                vec!["registry:proposal:review", "registry:proposal:review"],
                "generation",
            ),
            (
                "urn:breg:test",
                vec!["registry proposal review"],
                "generation",
            ),
            ("urn:breg:test", vec!["registry:proposal:review"], ""),
        ];
        for (resource, scopes, generation) in invalid {
            let result = DelegatedDisplayExchange::new(
                "https://idp.example.test/token".parse().unwrap(),
                "casework-source-reader".into(),
                fixtures::ed25519_pair().0,
                "https://idp.example.test".into(),
                resource.into(),
                scopes.into_iter().map(str::to_owned).collect(),
                generation.into(),
            );
            assert!(matches!(result, Err(ReviewContextError::Invalid)));
        }
    }

    #[test]
    fn task_projection_keeps_only_definitions_reachable_from_selected_properties() {
        let provider = projection_provider(serde_json::json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "$id":"urn:source-context",
            "type":"object",
            "required":["selected","ignored"],
            "properties":{
                "selected":{"$ref":"#/$defs/Zed"},
                "ignored":{"$ref":"https://untrusted.invalid/schema"}
            },
            "$defs":{
                "Zed":{"type":"object","required":["value"],"properties":{"value":{"$ref":"#/$defs/Alpha"}}},
                "Alpha":{"type":"string","maxLength":8},
                "Ignored":{"$ref":"https://untrusted.invalid/schema"}
            }
        }));
        let projected = provider
            .task_projection_schema(&["selected".into()])
            .unwrap();
        assert!(projected["$defs"].get("Zed").is_some());
        assert!(projected["$defs"].get("Alpha").is_some());
        assert!(projected["$defs"].get("Ignored").is_none());
        assert_eq!(projected["required"], serde_json::json!(["selected"]));
        assert!(provider
            .task_projection_schema(&["ignored".into()])
            .is_err());
    }

    #[tokio::test]
    async fn delegated_display_never_requests_include_answers_over_the_wire() {
        exercise_review_display(false).await;
    }

    #[tokio::test]
    async fn session_display_uses_only_the_allowed_reads_and_maps_marked_answers() {
        exercise_review_display(true).await;
    }

    async fn exercise_review_display(session: bool) {
        use registry_platform_config::sha256_uri;
        use registry_platform_testing::{
            fixtures, ExchangeProfile, TestActorKind, TestAuthorizationServer, TestClient,
        };
        use serde_json::json;
        use std::{collections::BTreeMap, time::SystemTime};
        use wiremock::{
            matchers::{method, path, query_param},
            Mock, MockServer, ResponseTemplate,
        };

        const ID: &str = "00000000-0000-4000-8000-000000000001";
        const DIGEST: &str =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const CASEWORK_RESOURCE: &str = "urn:casework:test";
        const BREG_RESOURCE: &str = "urn:breg:test";
        const SOURCE_CLIENT: &str = "casework-source-reader";
        const SOURCE_ACTOR: &str = "00000000-0000-4000-8000-0000000000c7";

        let (source_key, source_public) = fixtures::ed25519_pair();
        let idp = TestAuthorizationServer::builder()
            .exchange_profile(ExchangeProfile::IssuerQualifiedActor)
            .client(
                TestClient::new("casework-gateway")
                    .with_resource(CASEWORK_RESOURCE)
                    .with_actor_kind(TestActorKind::Human),
            )
            .client(
                TestClient::new(SOURCE_CLIENT)
                    .with_public_jwk(source_public)
                    .with_resource(BREG_RESOURCE)
                    .with_service_subject(SOURCE_ACTOR)
                    .with_exchange_subject_claim("registry_principal")
                    .with_exchange_subject_resource(CASEWORK_RESOURCE)
                    .with_exchange_scope_grant(
                        "casework:staff:delegated-read",
                        "registry:proposal:review",
                    ),
            )
            .start()
            .await;
        let expires_at = i64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
            + 60;
        let subject = idp.issue_access_token_with_claims(
            "casework-gateway",
            "staff-subject",
            CASEWORK_RESOURCE,
            "casework:staff:delegated-read",
            expires_at,
            BTreeMap::from([("registry_principal".into(), json!("staff-subject"))]),
        );

        let breg = MockServer::start().await;
        let mut schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:registry:breg:review-context:source:correct-address:address",
            "x-registry-review-context": {
                "registryId": "registry",
                "sourceNamespace": "source",
                "actionId": "correct-address",
                "contextId": "address"
            },
            "type": "object",
            "additionalProperties": false,
            "required": ["reference"],
            "properties": {"reference": {"type": "string", "maxLength": 128}}
        });
        let revision =
            sha256_uri(&registry_platform_canonical_json::canonicalize_json(&schema).unwrap());
        schema["x-registry-definition-revision"] = json!(revision);
        let schema_bytes = serde_json::to_string(&schema).unwrap();
        let contract = ReviewContextContract {
            id: "urn:registry:breg:review-context:source:correct-address:address".into(),
            revision: ContentDigest::parse(&revision).unwrap(),
            schema_digest: ContentDigest::parse(&sha256_uri(schema_bytes.as_bytes())).unwrap(),
        };
        let export = BregContextExport {
            api_version: DESCRIPTION_API_VERSION.into(),
            kind: DESCRIPTION_KIND.into(),
            source_namespace: "source".into(),
            action_id: "correct-address".into(),
            context_id: "address".into(),
            contract: contract.clone(),
            schema,
            schema_bytes,
        };
        let reply = |value: serde_json::Value| {
            ResponseTemplate::new(200)
                .insert_header(
                    "registry-engine-version",
                    registry_platform_buildinfo::DISPLAY_VERSION,
                )
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .insert_header("cache-control", "no-store")
                .insert_header("vary", "authorization, accept")
                .set_body_json(value)
        };
        let metadata = json!({
            "metadataVersion": "2",
            "id": "registry",
            "version": "1",
            "revision": DIGEST,
            "recordTypes": [],
            "operations": [],
            "proposals": {
                "method": "GET",
                "path": "/v1/proposals",
                "accessProfiles": [],
                "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": []},
                "actions": [{
                    "actionId": "correct-address",
                    "accessProfile": "reviewer",
                    "operations": ["get-review-context"],
                    "readableInputs": []
                }]
            }
        });
        let document = json!({
            "id": ID,
            "actionId": "correct-address",
            "actionRevision": DIGEST,
            "submissionVersion": 1,
            "revision": 1,
            "effectDigest": DIGEST,
            "subject": {
                "source": "source",
                "subjectType": "proposal",
                "id": ID,
                "version": "1",
                "digest": DIGEST
            },
            "context": {
                "reference": "native-proposal",
                "contract": contract,
                "fields": {"reference": "REF-42"}
            },
            "reviewable": true
        });
        Mock::given(method("GET"))
            .and(path("/v1/registry"))
            .and(query_param("accessProfile", "reviewer"))
            .respond_with(reply(metadata.clone()))
            .mount(&breg)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/proposals/{ID}/review-context")))
            .and(query_param("accessProfile", "reviewer"))
            .respond_with(reply(document.clone()))
            .mount(&breg)
            .await;
        let exchange = DelegatedDisplayExchange::new(
            idp.token_endpoint().parse().unwrap(),
            SOURCE_CLIENT.into(),
            source_key,
            idp.issuer(),
            BREG_RESOURCE.into(),
            vec!["registry:proposal:review".into()],
            "test-generation".into(),
        )
        .unwrap();
        let client = BaseRegistryClient::new(
            registry_breg_client::BaseRegistryClientConfig::new_without_peer_policy(
                breg.uri().parse().unwrap(),
            )
            .with_token_provider(std::sync::Arc::new(
                registry_breg_client::StaticToken::new("direct-service-credential").unwrap(),
            )),
        )
        .unwrap();
        let provider = BregContextProvider::new("provider".into(), export, client, "status".into())
            .unwrap()
            .with_delegated_display_exchange(exchange);
        let identity = ReviewContextIdentity {
            subject: SubjectBinding {
                source: "source".into(),
                subject_type: "proposal".into(),
                id: ID.into(),
                version: "1".into(),
                digest: ContentDigest::parse(DIGEST).unwrap(),
            },
            contract,
        };
        if session {
            let door = MockServer::start().await;
            let config = registry_breg_client::BaseRegistryClientConfig::new_without_peer_policy(
                format!("{}/source/", door.uri()).parse().unwrap(),
            )
            .with_gateway_answer_detection();
            let provider = provider
                .with_session_reads(BaseRegistryClient::new(config).unwrap(), "reviewer".into())
                .with_task_grant_profile("task-context".into())
                .unwrap();
            let mismatch = provider
                .human_display(HumanDisplayRequest {
                    identity: &identity,
                    source_profile_id: "other-reviewer",
                    credential: EphemeralCredential::new(&subject),
                    include_answers: true,
                })
                .await;
            assert!(
                breg.received_requests().await.unwrap().is_empty(),
                "a session profile mismatch must not reach the direct client"
            );
            assert!(door.received_requests().await.unwrap().is_empty());
            assert!(matches!(mismatch, Err(ReviewContextError::Denied)));

            let scalar_path = format!("/source/v1/proposals/{ID}/review-context");
            let exact_query = |request: &wiremock::Request, expected: &[(&str, &str)]| {
                request
                    .url
                    .query_pairs()
                    .eq(expected.iter().map(|(name, value)| {
                        (
                            std::borrow::Cow::Borrowed(*name),
                            std::borrow::Cow::Borrowed(*value),
                        )
                    }))
            };
            Mock::given(method("GET"))
                .and(path("/source/v1/registry"))
                .and(move |r: &wiremock::Request| exact_query(r, &[("accessProfile", "reviewer")]))
                .respond_with(reply(metadata.clone()))
                .mount(&door)
                .await;
            Mock::given(method("GET"))
                .and(path(scalar_path.as_str()))
                .and(move |r: &wiremock::Request| {
                    exact_query(
                        r,
                        &[
                            ("accessProfile", "reviewer"),
                            ("include", "answers"),
                            ("include", "messages"),
                        ],
                    )
                })
                .respond_with(reply(document.clone()))
                .mount(&door)
                .await;
            Mock::given(method("GET"))
                .and(path("/source/v1/proposals/review-context"))
                .and(move |r: &wiremock::Request| {
                    exact_query(r, &[("accessProfile", "reviewer"), ("ids", ID)])
                })
                .respond_with(reply(
                    json!({"items": [{"status": "visible", "id": ID, "context": document}]}),
                ))
                .mount(&door)
                .await;
            let display = || {
                provider.human_display(HumanDisplayRequest {
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new(&subject),
                    include_answers: true,
                })
            };
            display().await.expect("session scalar disclosure");
            let observations = provider
                .human_display_batch(
                    std::slice::from_ref(&identity),
                    "reviewer",
                    EphemeralCredential::new(&subject),
                )
                .await;
            assert_eq!(observations.len(), 1);
            assert!(observations[0].is_ok());
            // Both service reads use the direct stub, under its own bearer.
            let mut direct_metadata = metadata.clone();
            direct_metadata["proposals"]["actions"] = json!([
                {
                    "actionId": "correct-address", "accessProfile": "status",
                    "operations": ["get-review-status"], "readableInputs": []
                },
                {
                    "actionId": "correct-address", "accessProfile": "task-context",
                    "operations": ["get-task-grant-context"], "readableInputs": [],
                    "readableContextFields": ["reference"]
                }
            ]);
            Mock::given(method("GET"))
                .and(path("/v1/registry"))
                .and(|r: &wiremock::Request| {
                    r.url.query_pairs().any(|(k, v)| {
                        k == "accessProfile" && (v == "status" || v == "task-context")
                    })
                })
                .respond_with(reply(direct_metadata))
                .mount(&breg)
                .await;
            let mut status_document = document.clone();
            status_document["context"]
                .as_object_mut()
                .unwrap()
                .remove("fields");
            Mock::given(method("GET"))
                .and(path(format!("/v1/proposals/{ID}/review-status")))
                .and(query_param("accessProfile", "status"))
                .respond_with(reply(status_document))
                .mount(&breg)
                .await;
            assert!(provider.service_status(&identity).await.unwrap().reviewable);
            let purpose = ServiceContextRequest {
                identity: identity.clone(),
                request_id: uuid::Uuid::from_u128(1),
                task_id: uuid::Uuid::from_u128(2),
                task_revision: 1,
                policy: registry_casework_core::PolicyBinding {
                    id: "review".into(),
                    version: "1".into(),
                    digest: ContentDigest::parse(DIGEST).unwrap(),
                },
                purpose: "task-grant".into(),
                fields: vec!["reference".into()],
            };
            let expected = json!({
                "expected": {"actionId": "correct-address", "subject": document["subject"], "contract": identity.contract},
                "requestId": purpose.request_id, "taskId": purpose.task_id,
                "taskRevision": purpose.task_revision, "policy": purpose.policy,
                "purpose": purpose.purpose, "fields": purpose.fields
            });
            let mut task_document = document.clone();
            task_document["policy"] = json!(purpose.policy);
            task_document["authority"] = json!("casework");
            Mock::given(method("POST"))
                .and(path(format!("/v1/proposals/{ID}/task-grant-context")))
                .and(query_param("accessProfile", "task-context"))
                .and(wiremock::matchers::body_json(expected.clone()))
                .respond_with(reply(
                    json!({"request": expected, "proposal": task_document}),
                ))
                .mount(&breg)
                .await;
            assert!(
                provider
                    .task_grant_context(&purpose)
                    .await
                    .unwrap()
                    .reviewable
            );
            let direct_requests = breg.received_requests().await.unwrap();
            assert_eq!(direct_requests.len(), 4);
            for request in direct_requests {
                assert!(request
                    .headers
                    .get("authorization")
                    .is_some_and(|value| value == "Bearer direct-service-credential"));
            }
            let requests = door.received_requests().await.unwrap();
            assert_eq!(requests.len(), 4);
            let bearer = format!("Bearer {subject}");
            for request in requests {
                assert!(request
                    .headers
                    .get("authorization")
                    .is_some_and(|v| v == bearer.as_str()));
                for prohibited in [
                    "cookie",
                    "registry-source-authorization",
                    "registry-source-profile",
                ] {
                    assert!(!request.headers.contains_key(prohibited), "{prohibited}");
                }
            }
            for (status, expected) in [
                (401, ReviewContextError::SourceAuthorizationExpired),
                (403, ReviewContextError::Unavailable),
                (503, ReviewContextError::Unavailable),
            ] {
                door.reset().await;
                Mock::given(method("GET"))
                    .and(path("/source/v1/registry"))
                    .respond_with(reply(metadata.clone()))
                    .mount(&door)
                    .await;
                Mock::given(method("GET"))
                    .and(path(scalar_path.as_str()))
                    .respond_with(
                        ResponseTemplate::new(status).insert_header("registry-session-answer", "1"),
                    )
                    .mount(&door)
                    .await;
                assert!(matches!(display().await, Err(error) if error == expected));
            }
            // A 401 to a read that Casework makes with its own credential says
            // nothing about the record. A 401 to the reader stays concealed.
            for (status, code, expected) in [
                (
                    401,
                    Some("authentication.refused"),
                    ReviewContextError::Unavailable,
                ),
                (
                    401,
                    Some("gateway.sign-in"),
                    ReviewContextError::Unavailable,
                ),
                (401, None, ReviewContextError::Unavailable),
                (
                    403,
                    Some("profile.not-authorized"),
                    ReviewContextError::Concealed,
                ),
                (
                    404,
                    Some("resource.not-found"),
                    ReviewContextError::Concealed,
                ),
            ] {
                let refusal = || {
                    let answer = ResponseTemplate::new(status)
                        .insert_header(
                            "traceparent",
                            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                        )
                        .insert_header("cache-control", "no-store");
                    let Some(code) = code else {
                        return answer;
                    };
                    answer.set_body_raw(
                        json!({
                            "type": format!(
                                "https://id.registrystack.org/problems/registry-breg/{}",
                                code.replace('.', "/")
                            ),
                            "title": "Refused", "status": status, "detail": "Refused.",
                            "code": code, "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
                        })
                        .to_string(),
                        "application/problem+json",
                    )
                };
                for server in [&breg, &door] {
                    server.reset().await;
                    Mock::given(wiremock::matchers::any())
                        .respond_with(refusal())
                        .mount(server)
                        .await;
                }
                // The first round uses the cached bindings, the second asks
                // for the metadata again.
                for _ in 0..2 {
                    assert_eq!(
                        provider.service_status(&identity).await.unwrap_err(),
                        expected,
                        "{status} {code:?}"
                    );
                    assert_eq!(
                        provider.task_grant_context(&purpose).await.unwrap_err(),
                        expected,
                        "{status} {code:?}"
                    );
                }
                if code.is_some() {
                    assert!(matches!(
                        display().await,
                        Err(ReviewContextError::Concealed)
                    ));
                }
            }
            return;
        }
        let observed = provider
            .delegated_display(DelegatedDisplayRequest {
                identity: &identity,
                source_profile_id: "reviewer",
                credential: EphemeralCredential::new(&subject),
                credential_context: &DelegatedCredentialContext::verified(
                    idp.issuer(),
                    "staff-subject".into(),
                    CASEWORK_RESOURCE.into(),
                    expires_at,
                ),
            })
            .await
            .expect("delegated display succeeds");
        assert!(observed.answers.is_empty());
        let requests = breg.received_requests().await.unwrap();
        let context_req = requests
            .iter()
            .find(|r| r.url.path().ends_with("/review-context"))
            .expect("review-context request");
        assert!(
            !context_req
                .url
                .query_pairs()
                .any(|(key, _)| key == "include"),
            "delegated_display must never send include=answers on the wire: {}",
            context_req.url
        );
    }
}
