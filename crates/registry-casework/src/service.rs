use crate::{CaseworkAuthenticator, PostgresStore, ReviewRuntimeError, StoreError};
use registry_casework_core::{CaseworkProject, InboxPolicy, ReviewContextProvider};
use registry_platform_authcommon::FailedCheck;
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Deferred per-request human source credentials for single-target routes.
/// Verification runs only after route preconditions and Casework visibility
/// succeed, so unknown and invisible targets answer alike without leaking
/// target existence through credential checks.
#[derive(Clone)]
pub(crate) struct PendingHumanSource {
    authenticator: Arc<CaseworkAuthenticator>,
    primary: Arc<Zeroizing<String>>,
    source: Arc<Zeroizing<String>>,
    profile: String,
}

impl std::fmt::Debug for PendingHumanSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingHumanSource(<redacted>)")
    }
}

impl PendingHumanSource {
    pub(crate) fn new(
        authenticator: Arc<CaseworkAuthenticator>,
        primary: String,
        source: String,
        profile: String,
    ) -> Self {
        Self {
            authenticator,
            primary: Arc::new(Zeroizing::new(primary)),
            source: Arc::new(Zeroizing::new(source)),
            profile,
        }
    }

    pub(crate) async fn verify_and_wrap(
        &self,
        provider_id: &str,
        inner: Arc<dyn ReviewContextProvider>,
    ) -> Result<Arc<dyn ReviewContextProvider>, ReviewRuntimeError> {
        self.authenticator
            .verify_human_source_pair(&self.primary, &self.source, provider_id)
            .await
            .map_err(|_| {
                // Keep concealed single-target refusals indistinguishable on
                // operator logs as well as responses.
                let _ = crate::auth::CALLER_REMEDY.try_with(|slot| slot.set(None));
                ReviewRuntimeError::NotFound
            })?;
        Ok(Arc::new(
            crate::http::source_credentials::VerifiedSourceProvider::new(
                inner,
                Arc::clone(&self.source),
                self.profile.clone(),
            ),
        ))
    }
}

/// The primary credential of one invocation. Its source-specific proof is
/// evaluated after Casework admits the operation and re-used within the call.
#[derive(Clone)]
pub(crate) struct SessionHumanSource {
    authenticator: Arc<CaseworkAuthenticator>,
    token: Arc<Zeroizing<String>>,
    proof: Arc<tokio::sync::OnceCell<Result<(), crate::auth::AuthenticationError>>>,
}

impl SessionHumanSource {
    pub(crate) fn new(authenticator: Arc<CaseworkAuthenticator>, token: &str) -> Self {
        Self {
            authenticator,
            token: Arc::new(Zeroizing::new(token.to_owned())),
            proof: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    pub(crate) async fn verify_and_wrap(
        &self,
        inner: Arc<dyn ReviewContextProvider>,
        profile: String,
    ) -> Result<Arc<dyn ReviewContextProvider>, crate::auth::AuthenticationError> {
        (*self
            .proof
            .get_or_init(|| self.authenticator.verify_human_source_primary(&self.token))
            .await)?;
        Ok(Arc::new(
            crate::http::source_credentials::VerifiedSourceProvider::new(
                inner,
                Arc::clone(&self.token),
                profile,
            ),
        ))
    }
}

#[derive(Clone)]
pub struct CaseworkService {
    pub(crate) store: PostgresStore,
    pub(crate) providers: Arc<BTreeMap<String, Arc<dyn ReviewContextProvider>>>,
    pub(crate) project: Arc<CaseworkProject>,
    pub(crate) group_sources: Arc<BTreeMap<String, registry_casework_breg::GroupReader>>,
    pub(crate) task_authority: Option<Arc<crate::task_grants::TaskAuthority>>,
    pub(crate) completion_destinations: Arc<[String]>,
    pub(crate) document_store: Option<Arc<crate::DocumentStore>>,
    pub(crate) source_admitted: bool,
    pub(crate) pending_source: Option<PendingHumanSource>,
    pub(crate) session_source: Option<SessionHumanSource>,
}
impl std::fmt::Debug for CaseworkService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaseworkService")
            .field("providers", &self.providers.keys())
            .field("project", &self.project.project.id)
            .finish()
    }
}
impl CaseworkService {
    pub fn new(
        store: PostgresStore,
        project: CaseworkProject,
        providers: impl IntoIterator<Item = Arc<dyn ReviewContextProvider>>,
    ) -> Result<Self, ServiceError> {
        let mut registered = BTreeMap::new();
        for provider in providers {
            if registered
                .insert(provider.provider_id().to_owned(), provider)
                .is_some()
            {
                return Err(ServiceError::Configuration);
            }
        }
        for policy in &project.review_policies {
            if let registry_casework_core::ReviewContextPolicy::CurrentSource { provider, .. } =
                &policy.context
            {
                if !project.context_providers.iter().any(|p| p.id == *provider) {
                    return Err(ServiceError::Configuration);
                }
                if let Some(loaded) = registered.get(provider) {
                    if project
                        .required_context_capabilities(policy)
                        .iter()
                        .any(|c| !loaded.capabilities().contains(c))
                    {
                        return Err(ServiceError::Configuration);
                    }
                }
            }
        }
        let project = Arc::new(project);
        Ok(Self {
            store: store
                .with_current_configuration(Arc::clone(&project), Arc::new(registered.clone())),
            providers: Arc::new(registered),
            group_sources: Arc::default(),
            project,
            task_authority: None,
            completion_destinations: Arc::default(),
            document_store: None,
            source_admitted: false,
            pending_source: None,
            session_source: None,
        })
    }
    /// Install the operator-owned Record readers for grouped and returned filings.
    #[must_use]
    pub fn with_group_sources(
        mut self,
        readers: BTreeMap<String, registry_casework_breg::GroupReader>,
    ) -> Self {
        self.group_sources = Arc::new(readers);
        self
    }

    /// Only destinations configured on the current worker can accept a redelivery.
    #[must_use]
    pub fn with_completion_destinations(
        mut self,
        destinations: impl IntoIterator<Item = String>,
    ) -> Self {
        self.completion_destinations = destinations.into_iter().collect();
        self
    }

    pub fn store(&self) -> &PostgresStore {
        &self.store
    }
    pub fn inbox_policy(&self) -> &InboxPolicy {
        &self.project.inbox
    }
    pub async fn ready(&self) -> Result<(), ServiceError> {
        self.store.ready().await?;
        if !self.store.audit_ready().await {
            return Err(StoreError::AuditUnavailable.into());
        }
        Ok(())
    }
}
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("the Casework service configuration is invalid")]
    Configuration,
    #[error("the requested review task was not found")]
    NotFound(FailedCheck),
    /// An absence that conceals nothing and is not counted as a refusal.
    #[error("the requested resource was not found")]
    Absent,
    #[error("a separate source bearer token is required for current-source review work")]
    SourceAuthorizationRequired,
    #[error(transparent)]
    SourceAuthentication(crate::auth::AuthenticationError),
    #[error("a separate source bearer is not accepted for this review")]
    SourceHeaderNotAllowed,
    #[error("the caller is not authorized")]
    Forbidden(FailedCheck),
    #[error(transparent)]
    ReviewValidation(#[from] registry_casework_core::ReviewValidationError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Context(#[from] registry_casework_core::ReviewContextError),
}
