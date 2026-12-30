//! Invocation-local admission for human source reads.
use super::*;
use async_trait::async_trait;
use axum::extract::FromRequestParts;
use axum::http::{request::Parts, Method};
use zeroize::Zeroizing;

#[derive(Clone)]
struct ScopedState(HttpState);

/// State is overridden only inside one admitted request, never in the router.
pub(super) struct RequestState(pub HttpState);
impl FromRequestParts<HttpState> for RequestState {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &HttpState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ScopedState>()
                .map_or_else(|| state.clone(), |scope| scope.0.clone()),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CollectionTarget {
    Reviewer,
    Supervisor,
    Administrator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskTargetKind {
    Read,
    Assign,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestTargetKind {
    History,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Collection(CollectionTarget),
    Task { id: Uuid, kind: TaskTargetKind },
    Request { id: Uuid, kind: RequestTargetKind },
}

fn target(method: &Method, path: &str) -> Option<Target> {
    if method == Method::GET {
        match path {
            "/v1/review-tasks"
            | "/v1/review-tasks/next"
            | "/v1/review-tasks/holdings"
            | "/v1/review-tasks/own-decisions" => {
                return Some(Target::Collection(CollectionTarget::Reviewer));
            }
            "/v1/review-tasks/supervision" => {
                return Some(Target::Collection(CollectionTarget::Supervisor));
            }
            _ => {}
        }
    }
    if method == Method::POST {
        match path {
            "/v1/directory/clocks/recompute/preview" | "/v1/directory/clocks/recompute/apply" => {
                return Some(Target::Collection(CollectionTarget::Administrator));
            }
            "/v1/directory/caseload/preview" | "/v1/directory/caseload/apply" => {
                return Some(Target::Collection(CollectionTarget::Supervisor));
            }
            _ => {}
        }
    }
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() < 4 || !parts[0].is_empty() || parts[1] != "v1" {
        return None;
    }
    let id = Uuid::parse_str(parts[3]).ok()?;
    // A trailing slash is not the resource itself: `/v1/review-tasks/{id}/` names
    // no operation, so it never admits a source pair.
    if parts.get(4) == Some(&"") {
        return None;
    }
    let suffix = parts.get(4).copied().unwrap_or("");
    if parts[2] == "review-tasks"
        && [["file", "content"], ["context", "file"]]
            .iter()
            .any(|path| parts[4..] == *path)
        && method == Method::GET
    {
        return Some(Target::Task {
            id,
            kind: TaskTargetKind::Other,
        });
    }
    if parts[2] == "review-tasks" && parts.len() <= 5 {
        let kind = if method == Method::GET && suffix.is_empty() {
            Some(TaskTargetKind::Read)
        } else if method == Method::POST && suffix == "assign" {
            Some(TaskTargetKind::Assign)
        } else if (method == Method::GET
            && ["context", "draft", "file", "task-templates", "task-grants"].contains(&suffix))
            || (method == Method::POST
                && ["claim", "delegate", "decisions", "asks", "task-grants"].contains(&suffix))
            || ((method == Method::PUT || method == Method::DELETE)
                && ["draft", "file"].contains(&suffix))
        {
            Some(TaskTargetKind::Other)
        } else {
            None
        };
        return kind.map(|kind| Target::Task { id, kind });
    }
    if parts[2] == "review-requests" && parts.len() == 5 {
        if method == Method::GET && suffix == "history" {
            return Some(Target::Request {
                id,
                kind: RequestTargetKind::History,
            });
        }
        if (method == Method::GET && suffix == "clocks")
            || (method == Method::POST && suffix == "notes")
        {
            return Some(Target::Request {
                id,
                kind: RequestTargetKind::Other,
            });
        }
    }
    None
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, HttpError> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(HttpError::Invalid)?;
    if values.next().is_some() {
        return Err(HttpError::Invalid);
    }
    value.to_str().map_err(|_| HttpError::Invalid)
}

fn route_roles(target: Target) -> &'static [CaseworkActsAs] {
    match target {
        Target::Collection(CollectionTarget::Reviewer)
        | Target::Task {
            kind: TaskTargetKind::Read | TaskTargetKind::Other,
            ..
        }
        | Target::Request { .. } => REVIEWER_ROLES,
        Target::Collection(CollectionTarget::Supervisor)
        | Target::Task {
            kind: TaskTargetKind::Assign,
            ..
        } => SUPERVISOR_ROLES,
        Target::Collection(CollectionTarget::Administrator) => ADMINISTRATOR_ROLES,
    }
}

pub(super) async fn boundary(
    State(state): State<HttpState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !request.headers().contains_key(SOURCE_AUTHORIZATION_HEADER) {
        if let Err(error) = require_source_authorization(
            &state,
            request.method(),
            request.uri().path(),
            request.uri().query(),
            request.headers(),
        )
        .await
        {
            return error.into_response();
        }
        if guarded_target(request.method(), request.uri().path()).is_some()
            && state
                .service
                .providers
                .values()
                .any(|provider| provider.session_read_profile().is_some())
        {
            if let Ok(token) = bearer_credential(request.headers()) {
                let mut scoped = state;
                scoped.service.session_source = Some(crate::service::SessionHumanSource::new(
                    Arc::clone(&scoped.authenticator),
                    token,
                ));
                request.extensions_mut().insert(ScopedState(scoped));
            }
        }
        return next.run(request).await;
    }
    let admitted = admit(
        &state,
        request.method(),
        request.uri().path(),
        request.uri().query(),
        request.headers(),
    )
    .await;
    match admitted {
        Ok(Some(state)) => {
            request.extensions_mut().insert(ScopedState(state));
            next.run(request).await
        }
        // A submitted-context target reads no source. The handler sees the
        // request exactly as if the source pair had not been sent.
        Ok(None) => {
            let headers = request.headers_mut();
            headers.remove(SOURCE_AUTHORIZATION_HEADER);
            headers.remove(SOURCE_PROFILE_HEADER);
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

fn role_matches(target: Target, role: CaseworkActsAs) -> bool {
    match target {
        Target::Collection(CollectionTarget::Reviewer)
        | Target::Task {
            kind: TaskTargetKind::Read | TaskTargetKind::Other,
            ..
        }
        | Target::Request { .. } => {
            matches!(role, CaseworkActsAs::Staff | CaseworkActsAs::Supervisor)
        }
        Target::Collection(CollectionTarget::Supervisor)
        | Target::Task {
            kind: TaskTargetKind::Assign,
            ..
        } => role == CaseworkActsAs::Supervisor,
        Target::Collection(CollectionTarget::Administrator) => {
            role == CaseworkActsAs::Administrator
        }
    }
}

/// The target a request without a source credential is held to: a HEAD runs
/// the GET handler, so it is held as its GET is. A source credential is
/// admitted by [`target`], on the GET alone.
fn guarded_target(method: &Method, path: &str) -> Option<Target> {
    if method == Method::HEAD {
        target(&Method::GET, path)
    } else {
        target(method, path)
    }
}

/// Refuses a human collection request when `Registry-Source-Authorization` is
/// omitted and every policy in the project is current-source (or a source
/// profile was explicitly selected), before any store or source I/O.
/// Single-target routes resolve preconditions, role, visibility and eligibility
/// in their own handlers before issuing a source challenge.
async fn require_source_authorization(
    state: &HttpState,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), HttpError> {
    let Some(target @ Target::Collection(_)) = guarded_target(method, path) else {
        return Ok(());
    };
    let Ok(super::SplitQuery { access_profile, .. }) = split_access_profile_query(query) else {
        return Ok(());
    };
    let actor = match authenticate(
        state,
        headers,
        access_profile.as_deref(),
        route_roles(target),
    )
    .await
    {
        Ok((actor, _)) => actor,
        // The handler owns ordinary authentication failures. A verified
        // bearer's context refusal must precede any further admission work.
        Err(error @ (HttpError::CallContextInvalid(_) | HttpError::ActingForUnsupported(_))) => {
            return Err(error);
        }
        Err(_) => return Ok(()),
    };
    if !role_matches(target, actor.role)
        || !state.service.has_any_current_source_policy()
        || state.service.has_session_source_policy()
    {
        return Ok(());
    }
    if state.service.has_only_current_source_policies()
        || headers.contains_key(SOURCE_PROFILE_HEADER)
    {
        return Err(HttpError::SourceAuthorizationRequired);
    }
    Ok(())
}

/// Admits one request that carries a separate human source bearer.
///
/// For collection routes, cryptographic same-human verification runs here
/// against the project's single current-source provider before any inbox read
/// (even empty pages). For single-target task/request routes, only
/// target-independent syntax and primary authentication run here; provider
/// selection and same-human verification are deferred inside `CaseworkService`
/// until route extractors, preconditions, role checks and Casework visibility
/// have succeeded. `None` strips the source headers when the caller's role
/// cannot use the route so the handler returns its normal role refusal without
/// touching the database or any source provider.
async fn admit(
    state: &HttpState,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Result<Option<HttpState>, HttpError> {
    reject_retired_profile_headers(headers)?;
    let target = target(method, path).ok_or(HttpError::Invalid)?;
    if !state.service.providers.is_empty()
        && state
            .service
            .providers
            .values()
            .all(|provider| provider.session_read_profile().is_some())
    {
        return Err(HttpError::Invalid);
    }
    let source = parse_bearer_token(single_header(headers, SOURCE_AUTHORIZATION_HEADER)?)
        .map_err(bearer_refusal)?;
    registry_platform_authcommon::validate_compact_access_token(source)
        .map_err(|_| HttpError::AuthenticationRefused(FailedCheck::CredentialMalformed))?;
    single_header(headers, AUTHORIZATION.as_str())?;
    let super::SplitQuery { access_profile, .. } = split_access_profile_query(query)?;
    if !headers.contains_key(SOURCE_PROFILE_HEADER) {
        return Err(HttpError::SourceProfileRequired);
    }
    let profile = single_header(headers, SOURCE_PROFILE_HEADER)?;
    if !registry_casework_core::valid_profile_identifier(profile) {
        return Err(HttpError::Invalid);
    }
    let (actor, primary) = authenticate(
        state,
        headers,
        access_profile.as_deref(),
        route_roles(target),
    )
    .await?;
    if actor.role == CaseworkActsAs::Requester {
        return Err(HttpError::ProfileNotAuthorized(FailedCheck::AccessProfile));
    }
    if !role_matches(target, actor.role) {
        return Ok(None);
    }
    match target {
        Target::Collection(_) => {
            let provider = state.service.collection_human_source_provider()?;
            let original = state
                .service
                .providers
                .get(&provider)
                .ok_or(HttpError::AuthenticationRefused(FailedCheck::AccessProfile))?;
            if original.session_read_profile().is_some() {
                return Err(HttpError::Invalid);
            }
            // This fatal verification precedes any inbox observation, even empty pages.
            state
                .authenticator
                .verify_human_source_pair(primary, source, &provider)
                .await?;
            let scoped = VerifiedSourceProvider::new(
                Arc::clone(original),
                Arc::new(Zeroizing::new(source.to_owned())),
                profile.to_owned(),
            );
            let mut providers = (*state.service.providers).clone();
            providers.insert(provider, Arc::new(scoped));
            let mut state = state.clone();
            state.service.providers = Arc::new(providers);
            state.service.source_admitted = true;
            Ok(Some(state))
        }
        Target::Task { .. } | Target::Request { .. } => {
            let mut state = state.clone();
            state.service.pending_source = Some(crate::service::PendingHumanSource::new(
                Arc::clone(&state.authenticator),
                primary.to_owned(),
                source.to_owned(),
                profile.to_owned(),
            ));
            Ok(Some(state))
        }
    }
}

/// Holds a verified, profile-bound bearer for one human source read.
/// The request owns this handle; no store or process-wide cache receives it.
pub(crate) struct VerifiedSourceProvider {
    inner: Arc<dyn ReviewContextProvider>,
    token: Arc<Zeroizing<String>>,
    profile: String,
}
impl VerifiedSourceProvider {
    pub(crate) fn new(
        inner: Arc<dyn ReviewContextProvider>,
        token: Arc<Zeroizing<String>>,
        profile: String,
    ) -> Self {
        Self {
            inner,
            token,
            profile,
        }
    }
}
impl std::fmt::Debug for VerifiedSourceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedSourceProvider(<redacted>)")
    }
}
#[async_trait]
impl ReviewContextProvider for VerifiedSourceProvider {
    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        self.inner.capabilities()
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        if request.source_profile_id != self.profile {
            return Err(ReviewContextError::Denied);
        }
        self.inner
            .human_display(HumanDisplayRequest {
                include_answers: request.include_answers,
                identity: request.identity,
                source_profile_id: &self.profile,
                credential: EphemeralCredential::new(&self.token),
            })
            .await
    }
    async fn human_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        profile: &str,
        _credential: EphemeralCredential<'_>,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if profile != self.profile {
            return vec![Err(ReviewContextError::Denied); identities.len()];
        }
        self.inner
            .human_display_batch(
                identities,
                &self.profile,
                EphemeralCredential::new(&self.token),
            )
            .await
    }
    fn for_display_page(self: Arc<Self>) -> Option<Arc<dyn ReviewContextProvider>> {
        Some(Arc::new(Self {
            inner: Arc::clone(&self.inner).for_display_page()?,
            token: Arc::clone(&self.token),
            profile: self.profile.clone(),
        }))
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.inner.service_status(identity).await
    }
    async fn task_grant_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        self.inner.task_grant_context(request).await
    }
    async fn routing_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        self.inner.routing_context(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A HEAD runs the GET handler, so an omitted source credential is
    /// refused on it exactly as on the GET; a source credential is still
    /// admitted on the GET alone.
    #[test]
    fn a_head_is_held_to_source_authorization_as_its_get_is() {
        let id = "00000000-0000-4000-8000-000000000001";
        for path in [
            "/v1/review-tasks".to_owned(),
            "/v1/review-tasks/next".to_owned(),
            "/v1/review-tasks/holdings".to_owned(),
            "/v1/review-tasks/own-decisions".to_owned(),
            "/v1/review-tasks/supervision".to_owned(),
            format!("/v1/review-tasks/{id}"),
            format!("/v1/review-requests/{id}/history"),
        ] {
            let read = target(&Method::GET, &path);
            assert!(read.is_some(), "{path}");
            assert_eq!(guarded_target(&Method::HEAD, &path), read, "{path}");
            assert_eq!(guarded_target(&Method::GET, &path), read, "{path}");
            assert!(target(&Method::HEAD, &path).is_none(), "{path}");
        }
        for path in [
            "/v1/directory/caseload/preview".to_owned(),
            format!("/v1/review-tasks/{id}/claim"),
        ] {
            assert!(guarded_target(&Method::HEAD, &path).is_none(), "{path}");
        }
    }

    #[test]
    fn source_header_is_admitted_only_on_exact_ordinary_source_operations() {
        let id = "00000000-0000-4000-8000-000000000001";
        for (method, path) in [
            (Method::GET, "/v1/review-tasks".to_owned()),
            (Method::GET, "/v1/review-tasks/next".to_owned()),
            (Method::GET, "/v1/review-tasks/holdings".to_owned()),
            (Method::GET, "/v1/review-tasks/own-decisions".to_owned()),
            (Method::GET, "/v1/review-tasks/supervision".to_owned()),
            (
                Method::POST,
                "/v1/directory/clocks/recompute/preview".to_owned(),
            ),
            (
                Method::POST,
                "/v1/directory/clocks/recompute/apply".to_owned(),
            ),
            (Method::POST, "/v1/directory/caseload/preview".to_owned()),
            (Method::POST, "/v1/directory/caseload/apply".to_owned()),
        ] {
            assert!(target(&method, &path).is_some(), "{method} {path}");
        }
        for suffix in ["", "/context", "/draft", "/task-templates", "/task-grants"] {
            let expected_kind = if suffix.is_empty() {
                TaskTargetKind::Read
            } else {
                TaskTargetKind::Other
            };
            assert_eq!(
                target(&Method::GET, &format!("/v1/review-tasks/{id}{suffix}")),
                Some(Target::Task {
                    id: Uuid::parse_str(id).unwrap(),
                    kind: expected_kind,
                })
            );
        }
        for suffix in [
            "claim",
            "assign",
            "delegate",
            "decisions",
            "asks",
            "task-grants",
        ] {
            assert!(target(&Method::POST, &format!("/v1/review-tasks/{id}/{suffix}")).is_some());
        }
        for method in [Method::PUT, Method::DELETE] {
            assert!(target(&method, &format!("/v1/review-tasks/{id}/draft")).is_some());
        }
        for suffix in ["history", "clocks"] {
            assert!(target(&Method::GET, &format!("/v1/review-requests/{id}/{suffix}")).is_some());
        }
        assert!(target(&Method::POST, &format!("/v1/review-requests/{id}/notes")).is_some());
        for path in [
            "/health",
            "/ready",
            "/v1/casework",
            "/v1/directory",
            "/v1/directory/targets",
            "/v1/directory/bootstrap",
            "/v1/directory/absences",
            "/v1/review-policies",
            "/v1/review-requests",
            "/v1/review-results",
            "/v1/delegated-staff/review-tasks",
        ] {
            for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
                assert!(target(&method, path).is_none());
            }
        }
        for path in [
            format!("/v1/review-tasks/{id}/release"),
            format!("/v1/review-tasks/{id}/task-grants/{id}/revoke"),
            format!("/v1/review-accountability/{id}"),
            format!("/v1/delegated-staff/review-tasks/{id}/context"),
            format!("/v1/task-grants/{id}/assertion"),
            format!("/v1/task-grants/{id}/status"),
            format!("/v1/review-requests/{id}/cancel"),
        ] {
            for method in [Method::GET, Method::POST] {
                assert!(target(&method, &path).is_none());
            }
        }
    }

    /// The shared shape file is the contract for pair-mode callers. Over the
    /// closed universe of operations in the committed OpenAPI
    /// document, `target()` admits an operation if and only if the file lists it, and
    /// the file's query names are the operation's.
    #[test]
    fn target_admits_exactly_the_shared_source_pair_shapes() {
        let openapi: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../products/casework/generated/registry-casework.openapi.json"
        ))
        .unwrap();
        let shape_file: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../products/casework/contracts/source-pair-routes.json"
        ))
        .unwrap();
        let names = |values: &serde_json::Value| -> Vec<String> {
            let mut names: Vec<String> = values
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect();
            names.sort();
            names
        };
        let mut listed = std::collections::BTreeMap::new();
        for shape in shape_file["shapes"].as_array().unwrap() {
            let key = (
                shape["method"].as_str().unwrap().to_owned(),
                shape["path"].as_str().unwrap().to_owned(),
            );
            assert!(
                listed.insert(key.clone(), names(&shape["query"])).is_none(),
                "duplicate shape {key:?}"
            );
        }
        assert_eq!(listed.len(), 30);

        let id = "00000000-0000-4000-8000-000000000001";
        let mut operations = 0;
        for (template, item) in openapi["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let Ok(method) = Method::from_bytes(method.to_ascii_uppercase().as_bytes()) else {
                    continue;
                };
                if !operation.is_object() {
                    continue;
                }
                operations += 1;
                let path = template
                    .split('/')
                    .map(|segment| {
                        if segment.starts_with('{') {
                            id
                        } else {
                            segment
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let key = (method.as_str().to_owned(), template.clone());
                let admitted = target(&method, &path).is_some();
                assert_eq!(
                    admitted,
                    listed.contains_key(&key),
                    "{method} {template}: target() and the shape file disagree"
                );
                if let Some(query) = listed.get(&key) {
                    let mut expected: Vec<String> = operation["parameters"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|parameter| parameter["in"] == "query")
                        .map(|parameter| parameter["name"].as_str().unwrap().to_owned())
                        .collect();
                    expected.sort();
                    assert_eq!(query, &expected, "{method} {template}: query names");
                }
            }
        }
        assert!(operations > listed.len());
        for (method, template) in listed.keys() {
            assert!(
                openapi["paths"][template][method.to_ascii_lowercase()].is_object(),
                "{method} {template} is listed but not in the OpenAPI document"
            );
        }

        // Near misses of listed shapes: a wrong method, a trailing slash, an extra or
        // missing segment, a malformed identifier, and a different prefix.
        for (method, path) in [
            (Method::HEAD, "/v1/review-tasks".to_owned()),
            (Method::POST, "/v1/review-tasks/next".to_owned()),
            (Method::GET, "/v1/review-tasks/".to_owned()),
            (Method::GET, "/v1/review-tasks/next/".to_owned()),
            (Method::GET, "/v1/directory/caseload/preview".to_owned()),
            (Method::POST, "/v1/directory/caseload".to_owned()),
            (Method::POST, "/v1/directory/caseload/apply/x".to_owned()),
            (Method::GET, "/v2/review-tasks".to_owned()),
            (Method::GET, "v1/review-tasks".to_owned()),
            (Method::GET, format!("/v1/review-tasks/{id}/")),
            (Method::GET, format!("/v1/review-tasks/{id}/context/x")),
            (Method::GET, format!("/v1/review-tasks/{id}/claim")),
            (Method::PATCH, format!("/v1/review-tasks/{id}/draft")),
            (Method::PUT, format!("/v1/review-tasks/{id}/decisions")),
            (
                Method::GET,
                "/v1/review-tasks/not-a-uuid/context".to_owned(),
            ),
            (Method::GET, format!("/v1/review-requests/{id}")),
            (Method::POST, format!("/v1/review-requests/{id}/history")),
            (Method::GET, format!("/v1/review-requests/{id}/history/x")),
            (Method::GET, format!("/v1/review-results/{id}/history")),
        ] {
            assert!(target(&method, &path).is_none(), "{method} {path}");
        }
    }

    #[test]
    fn duplicate_and_non_text_source_selectors_are_not_chosen() {
        for name in [
            SOURCE_AUTHORIZATION_HEADER,
            SOURCE_PROFILE_HEADER,
            "authorization",
        ] {
            let mut headers = HeaderMap::new();
            assert!(single_header(&headers, name).is_err());
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                "first".parse().unwrap(),
            );
            assert_eq!(single_header(&headers, name).unwrap(), "first");
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                "second".parse().unwrap(),
            );
            assert!(single_header(&headers, name).is_err());
        }
    }

    struct Capture(Arc<Mutex<Vec<String>>>);
    #[async_trait]
    impl ReviewContextProvider for Capture {
        fn provider_id(&self) -> &str {
            "source"
        }
        fn capabilities(&self) -> &[ReviewContextCapability] {
            &[
                ReviewContextCapability::HumanDisplay,
                ReviewContextCapability::ServiceStatus,
            ]
        }
        async fn human_display(
            &self,
            request: HumanDisplayRequest<'_>,
        ) -> Result<HumanDisplayObservation, ReviewContextError> {
            self.0
                .lock()
                .unwrap()
                .push(request.credential.expose().to_owned());
            Ok(HumanDisplayObservation {
                additional_forms: Default::default(),
                messages: None,
                office_unread_messages: None,
                answers: Default::default(),
                identity: request.identity.clone(),
                reviewable: true,
                display_reference: None,
                fields: Default::default(),
            })
        }
        async fn service_status(
            &self,
            identity: &ReviewContextIdentity,
        ) -> Result<ServiceStatusObservation, ReviewContextError> {
            Ok(ServiceStatusObservation {
                identity: identity.clone(),
                reviewable: true,
            })
        }
    }

    #[tokio::test]
    async fn verified_provider_handles_do_not_forward_casework_or_mix_invocations() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let inner: Arc<dyn ReviewContextProvider> = Arc::new(Capture(captured.clone()));
        let first = VerifiedSourceProvider::new(
            inner.clone(),
            Arc::new(Zeroizing::new("source-first-canary".into())),
            "source-profile".into(),
        );
        let second = VerifiedSourceProvider::new(
            inner,
            Arc::new(Zeroizing::new("source-second-canary".into())),
            "source-profile".into(),
        );
        assert!(!format!("{first:?}").contains("canary"));
        let digest = ContentDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
        let identity = ReviewContextIdentity {
            subject: registry_casework_core::SubjectBinding {
                source: "source".into(),
                subject_type: "proposal".into(),
                id: "one".into(),
                version: "1".into(),
                digest: digest.clone(),
            },
            contract: ReviewContextContract {
                id: "context".into(),
                revision: digest.clone(),
                schema_digest: digest,
            },
        };
        let request = || HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "source-profile",
            credential: EphemeralCredential::new("casework-canary"),
        };
        let (a, b) = tokio::join!(
            first.human_display(request()),
            second.human_display(request())
        );
        a.unwrap();
        b.unwrap();
        let mut tokens = captured.lock().unwrap().clone();
        tokens.sort();
        assert_eq!(tokens, ["source-first-canary", "source-second-canary"]);
        assert!(first
            .human_display(HumanDisplayRequest {
                include_answers: true,
                identity: &identity,
                source_profile_id: "wrong",
                credential: EphemeralCredential::new("casework-canary")
            })
            .await
            .is_err());
        assert_eq!(captured.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pending_human_source_refuses_marked_secondary_token_with_visibility_concealment() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        use registry_platform_oidc::{
            DeclaredKinds, JwksFetcher, JwksFetcherConfig, PeerPolicy, TokenVerifierConfig,
            POSTURE_CLAIM,
        };
        use serde_json::json;
        use std::collections::BTreeMap;

        const ISSUER: &str = "https://casework-source.test";
        const CASEWORK_AUD: &str = "urn:casework:test";
        const SOURCE_AUD: &str = "urn:breg:test";
        const CLIENT: &str = "review-ui";
        const SECRET: &[u8] = b"01234567890123456789012345678901";

        let keys = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({"keys": [{
                "kty": "oct",
                "kid": "test",
                "alg": "HS256",
                "use": "sig",
                "k": URL_SAFE_NO_PAD.encode(SECRET),
            }]}))
            .unwrap(),
            JwksFetcherConfig::defaults(),
        ));
        let project = CaseworkProject {
            api_version: CASEWORK_API_VERSION.to_owned(),
            kind: CASEWORK_KIND.to_owned(),
            project: ProjectIdentity::new("source-pair-fixture".parse().unwrap(), "1".to_owned()),
            access_profiles: Vec::new(),
            queues: Vec::new(),
            teams: Vec::new(),
            context_providers: Vec::new(),
            review_policies: Vec::new(),
            trusted_producers: Vec::new(),
            calendars: Vec::new(),
            clocks: Vec::new(),
            inbox: InboxPolicy::default(),
            task_templates: Vec::new(),
            hooks: Vec::new(),
        };
        let build_auth = |peer_policy| {
            let verifier = TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec![CASEWORK_AUD.to_owned()],
                vec![Algorithm::HS256],
                vec!["at+jwt".to_owned()],
            )
            .with_scope_claim("scope")
            .with_allowed_clients(vec![CLIENT.to_owned()]);
            Arc::new(
                CaseworkAuthenticator::new(
                    &project,
                    vec![crate::CaseworkIssuerVerifier {
                        id: "main".to_owned(),
                        verifier,
                        keys: Arc::clone(&keys),
                        declared: DeclaredKinds::None,
                        access_profiles: None,
                    }],
                )
                .expect("one issuer entry")
                .with_peer_policy(peer_policy)
                .with_human_source_audiences(BTreeMap::from([(
                    "source".to_owned(),
                    SOURCE_AUD.to_owned(),
                )])),
            )
        };
        let now = chrono::Utc::now().timestamp();
        let sign = |claims: serde_json::Value| {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("test".to_owned());
            header.typ = Some("at+jwt".to_owned());
            jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(SECRET)).unwrap()
        };
        let primary = sign(json!({
            "iss": ISSUER,
            "aud": CASEWORK_AUD,
            "sub": "person-1",
            "azp": CLIENT,
            "scope": "casework:review",
            "registry_actor_kind": "human",
            "iat": now,
            "exp": now + 300,
        }));
        let marked_source = sign(json!({
            "iss": ISSUER,
            "aud": SOURCE_AUD,
            "sub": "person-1",
            "azp": CLIENT,
            "scope": "breg:read",
            "registry_actor_kind": "human",
            "iat": now,
            "exp": now + 300,
            POSTURE_CLAIM: "development",
        }));

        let captured = Arc::new(Mutex::new(Vec::new()));
        let inner: Arc<dyn ReviewContextProvider> = Arc::new(Capture(Arc::clone(&captured)));
        let prod_pending = crate::service::PendingHumanSource::new(
            build_auth(PeerPolicy::RefuseDevelopmentPeer),
            primary.clone(),
            marked_source.clone(),
            "source-profile".to_owned(),
        );
        let (prod_err, prod_remedy) = CALLER_REMEDY
            .scope(std::cell::Cell::new(Some("stale")), async {
                let err = prod_pending
                    .verify_and_wrap("source", Arc::clone(&inner))
                    .await
                    .err()
                    .expect("production refuses a development-marked deferred source token");
                (err, CALLER_REMEDY.with(std::cell::Cell::get))
            })
            .await;
        assert!(matches!(prod_err, ReviewRuntimeError::NotFound));
        assert_eq!(prod_remedy, None, "concealed refusal clears caller remedy");
        let http_error = HttpError::from(prod_err);
        assert_eq!(http_error.problem(), ProblemCode::RequestNotFound);
        assert_eq!(http_error.failed_check(), Some(FailedCheck::Visibility));
        assert!(captured.lock().unwrap().is_empty());

        let dev_pending = crate::service::PendingHumanSource::new(
            build_auth(PeerPolicy::AcceptDevelopmentPeer),
            primary,
            marked_source,
            "source-profile".to_owned(),
        );
        let verified = dev_pending
            .verify_and_wrap("source", inner)
            .await
            .expect("development admits a development-marked deferred source token");
        let digest = ContentDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
        let identity = ReviewContextIdentity {
            subject: registry_casework_core::SubjectBinding {
                source: "source".into(),
                subject_type: "proposal".into(),
                id: "one".into(),
                version: "1".into(),
                digest: digest.clone(),
            },
            contract: ReviewContextContract {
                id: "context".into(),
                revision: digest.clone(),
                schema_digest: digest,
            },
        };
        verified
            .human_display(HumanDisplayRequest {
                include_answers: true,
                identity: &identity,
                source_profile_id: "source-profile",
                credential: EphemeralCredential::new("unused"),
            })
            .await
            .expect("development source provider runs");
        assert_eq!(captured.lock().unwrap().len(), 1);
    }
}
