// SPDX-License-Identifier: Apache-2.0

//! The HTTP surface.
//!
//! The runtime answers `/health` and `/ready` without a credential and the
//! document routes only after it verifies the caller's bearer token and
//! resolves it to one access profile. Every other request is refused with a
//! problem from the closed vocabulary. Every response carries the request's
//! trace and `Cache-Control: no-store`; a credential refusal carries
//! `WWW-Authenticate: Bearer`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest as _, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION,
    RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use registry_documents_core::{
    type_uri, Caller, DocumentPolicy, IssueGrantRequest, OperatorActionRequest, ProblemCode,
    ReserveDocumentRequest, WorkState, HEALTH_PATH, READY_PATH,
};
use registry_platform_authcommon::{
    parse_bearer_token, DeclaredScope, FailedCheck, RefusalClass, RefusalNote,
};
use registry_platform_httpsec::{
    normalize_framework_rejection, request_body_limit_default, security_headers, CspBuilder,
    FrameworkRejection, ProblemBody, TraceContext,
};

use registry_platform_oidc::call_context::{
    refuse_unsupported_acting_for, ActingForUnsupported, CallContextVerificationError,
    VerifiedCallContext, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::mandate::{
    Mandate, MandateActor, MandateBasis, MandateCheckRequest, MandateCheckResult, MandateOperation,
};
use registry_platform_yaml::{ExternalId, LocalId};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use uuid::Uuid;

use crate::audit::DocumentsAudit;
use crate::auth::{AuthenticationError, DocumentsAuthenticator, RequestRefusal};
use crate::metrics::{serve_metrics, MetricsState, METRICS_PATH};
use crate::service::{
    DocumentService, OperatorAction, PageRequest, ReadTarget, RefusalCode, Representative,
    ServiceError, WorkItem,
};
use crate::store::PostgresStore;
use registry_platform_config::{Posture, PostureReport};
use registry_platform_httpsec::refusal_detail::name_failed_check;

tokio::task_local! {
    static REQUEST_TRACE: TraceContext;
}

/// Every problem the HTTP surface can answer with.
pub const HTTP_PROBLEMS: &[ProblemCode] = ProblemCode::ALL;

pub use registry_documents_core::{
    DOCUMENTS_PATH, DOCUMENT_CONTENT_PATH, DOCUMENT_ERASURE_PATH, DOCUMENT_GRANTS_PATH,
    DOCUMENT_PATH, GRANTS_PATH, GRANT_PATH, GRANT_RECEIPTS_PATH, GRANT_SETTLEMENTS_PATH,
    IDEMPOTENCY_KEY_HEADER, MAXIMUM_IDEMPOTENCY_KEY_BYTES, OPERATOR_ERASURE_JOBS_PATH,
    OPERATOR_ERASURE_JOB_DISCARD_PATH, OPERATOR_ERASURE_JOB_PATH, OPERATOR_ERASURE_JOB_REPLAY_PATH,
    OPERATOR_HOOK_DELIVERIES_PATH, OPERATOR_HOOK_DELIVERY_DISCARD_PATH,
    OPERATOR_HOOK_DELIVERY_PATH, OPERATOR_HOOK_DELIVERY_REPLAY_PATH,
    OPERATOR_VERIFICATION_JOBS_PATH, OPERATOR_VERIFICATION_JOB_DISCARD_PATH,
    OPERATOR_VERIFICATION_JOB_PATH, OPERATOR_VERIFICATION_JOB_REPLAY_PATH, POLICIES_PATH,
    RESERVATION_RECEIPTS_PATH, RESERVATION_SETTLEMENTS_PATH, UPLOAD_CONTENT_PATH,
};

/// Apply the shared fallbacks and boundary layers. `limited` routes take
/// the default request body limit; `unlimited` routes bound their own body.
/// The layer naming the failed check in a development body is placed by the
/// caller, outside whatever records refusals.
fn finish<S>(limited: Router<S>, unlimited: Router<S>, posture: Posture) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    limited
        .layer(request_body_limit_default())
        .merge(unlimited)
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn(http_boundary))
        .layer(security_headers(CspBuilder::restrictive(), posture).without_hsts())
}

/// The operator-private router the metrics listener serves: the series, with
/// the queues sampled at each scrape. It shares the boundary layers and the
/// refusals of the serving router, and answers nothing else.
pub fn metrics_router(state: MetricsState, posture: Posture) -> Router {
    finish(
        Router::new()
            .route(METRICS_PATH, get(serve_metrics))
            .with_state(state),
        Router::new(),
        posture,
    )
    .layer(name_failed_check(posture))
}

async fn http_boundary(request: axum::http::Request<axum::body::Body>, next: Next) -> Response {
    let trace = TraceContext::from_headers(request.headers());
    let mut response = REQUEST_TRACE
        .scope(trace.clone(), async move {
            normalize_framework_rejection(next.run(request).await, framework_rejection_problem)
        })
        .await;
    trace.apply(response.headers_mut());
    response.headers_mut().insert(
        CACHE_CONTROL,
        "no-store"
            .parse()
            .expect("the no-store policy is a valid header value"),
    );
    response
}

/// Framework rejections carry axum's own bodies, which no Document Store
/// caller was promised. The statuses are kept; the body becomes the
/// vocabulary's `request.*` problem for that status.
fn framework_rejection_problem(kind: FrameworkRejection) -> Response {
    problem_response(match kind {
        FrameworkRejection::Invalid => ProblemCode::RequestInvalid,
        FrameworkRejection::BodyTooLarge => ProblemCode::RequestBodyTooLarge,
        FrameworkRejection::UnsupportedMediaType => ProblemCode::RequestUnsupportedMediaType,
        FrameworkRejection::Unprocessable => ProblemCode::RequestUnprocessable,
    })
}

async fn route_not_found() -> Response {
    problem_response(ProblemCode::RequestNotFound)
}

async fn method_not_allowed() -> Response {
    problem_response(ProblemCode::RequestMethodNotAllowed)
}

async fn health() -> StatusCode {
    StatusCode::OK
}

/// What `/ready` asks before it answers.
#[derive(Clone, Debug)]
pub enum Readiness {
    /// The audit destination can take an entry, and the store answers with
    /// the expected schema, its ledger naming active the package this
    /// runtime serves for its database id, and the runtime role's grants
    /// current. Once an operator applies another package, the runtime
    /// answers not ready until it is restarted onto it.
    Store {
        store: PostgresStore,
        database_id: String,
        package_digest: String,
        audit: DocumentsAudit,
    },
    /// A fixed answer, for tests of the HTTP surface without a database.
    #[cfg(test)]
    Fixed(bool),
}

impl Readiness {
    /// Ask `audit` instead, for a runtime whose routes write to it.
    #[cfg(feature = "postgres-test")]
    pub(crate) fn watch_audit(&mut self, audit: DocumentsAudit) {
        match self {
            Self::Store { audit: watched, .. } => *watched = audit,
            #[cfg(test)]
            Self::Fixed(_) => {}
        }
    }

    async fn is_ready(&self) -> bool {
        match self {
            Self::Store {
                store,
                database_id,
                package_digest,
                audit,
            } => {
                if !audit.ready().await {
                    tracing::warn!("the Document Store audit destination is not ready");
                    return false;
                }
                match crate::activation::check_runtime(store, database_id, package_digest).await {
                    Ok(_) => true,
                    Err(error) => {
                        tracing::warn!(error = %error, "the Document Store database is not ready");
                        false
                    }
                }
            }
            #[cfg(test)]
            Self::Fixed(ready) => *ready,
        }
    }
}

/// A readiness object while ready; `service.unavailable` otherwise, which
/// names no cause. The log carries the cause.
async fn ready(State((readiness, posture)): State<(Readiness, PostureReport)>) -> Response {
    if readiness.is_ready().await {
        let mut body = posture.ready_member();
        body.insert("status".into(), "ready".into());
        axum::Json(body).into_response()
    } else {
        problem_response(ProblemCode::ServiceUnavailable)
    }
}

/// The readiness probe, over its own state.
fn readiness_router<S>(readiness: Readiness, posture: PostureReport) -> Router<S> {
    Router::new()
        .route(READY_PATH, get(ready))
        .with_state((readiness, posture))
}

fn current_trace() -> TraceContext {
    REQUEST_TRACE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| TraceContext::server_created())
}

/// A problem body, and the current generation of the item an operator
/// action named another generation of.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Problem {
    #[serde(flatten)]
    body: ProblemBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_generation: Option<u64>,
}

/// Render one problem: the pinned code, title, status, and detail from the
/// closed vocabulary, under the answering request's trace.
pub(crate) fn problem_response(problem: ProblemCode) -> Response {
    problem_response_naming(problem, None)
}

/// Render one problem, naming the item's current generation when one is
/// given.
fn problem_response_naming(problem: ProblemCode, current_generation: Option<u64>) -> Response {
    let trace = current_trace();
    let status = problem.http_status();
    let body = ProblemBody {
        type_uri: type_uri(problem.code()),
        title: problem.title(),
        status,
        detail: problem.detail(),
        code: problem.code(),
        trace_id: trace.trace_id.clone(),
    };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (
        status,
        [(CONTENT_TYPE, "application/problem+json")],
        Json(Problem {
            body,
            current_generation,
        }),
    )
        .into_response();
    trace.apply(response.headers_mut());
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            "Bearer"
                .parse()
                .expect("the bearer challenge is a valid header value"),
        );
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            RETRY_AFTER,
            "5".parse()
                .expect("the retry interval is a valid header value"),
        );
    }
    response
}

/// What the document routes act with: the operations and the
/// authenticator every route resolves its caller through first.
#[derive(Clone, Debug)]
pub struct DocumentRoutes {
    pub service: Arc<DocumentService>,
    pub authenticator: Arc<DocumentsAuthenticator>,
    pub readiness: Readiness,
    pub posture: PostureReport,
}

/// What a route is, for the checks that differ between routes.
#[derive(Clone, Copy, Debug)]
enum DocumentRoute {
    /// The list of documents and the details of one.
    Read,
    /// The content of one version.
    Download,
    /// The active grants that name the caller.
    ReceivedGrants,
    Other,
}

impl DocumentRoute {
    /// Only list, read and download can require a representative's context.
    const fn allows_party(self) -> bool {
        matches!(self, Self::Read | Self::Download)
    }

    /// Whether a caller whose profile requires no scope may use the route.
    /// Its token alone proves no authority, so a route stays closed until it
    /// is named here. Both that are open answer only what a grant names.
    const fn open_without_scope(self) -> bool {
        matches!(self, Self::Download | Self::ReceivedGrants)
    }
}

impl DocumentRoutes {
    /// The verified caller, before anything else of the request is read.
    /// A missing or refused credential is `authentication.refused`; a token
    /// that resolves to no access profile is `profile.not-authorized`.
    async fn caller(
        &self,
        headers: &HeaderMap,
        route: DocumentRoute,
    ) -> Result<(Caller, Option<VerifiedCallContext>), Refusal> {
        let (caller, context) = authenticate_request(
            &self.authenticator,
            headers,
            route,
            self.service.register_audiences(),
            self.service.document_policies(),
        )
        .await?;
        self.service.admit().await?;
        Ok((caller, context))
    }

    /// Ask about every applicable source before looking up a document. The
    /// active package must admit the request before the context leaves the store.
    async fn check_mandates(
        &self,
        headers: &HeaderMap,
        operation: MandateOperation,
        caller: &Caller,
        verified: &VerifiedCallContext,
    ) -> Result<(Representative, Vec<Mandate>), Refusal> {
        let (Some(person), Some(acting_for)) = (verified.person(), &verified.acting_for) else {
            return Err(ActingForUnsupported.into());
        };
        let Some(client) = self
            .authenticator
            .mandate_checks
            .as_ref()
            .and_then(|checks| checks.by_audience(&acting_for.register))
        else {
            return Err(ActingForUnsupported.into());
        };
        // The verifier accepted exactly one compact token from these headers.
        let Some(token) = headers
            .get(TXN_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
        else {
            return Err(invalid_context(
                CallContextVerificationError::MalformedToken,
            ));
        };
        let Ok(party) = Uuid::parse_str(&acting_for.party) else {
            return Err(invalid_context(
                CallContextVerificationError::MalformedActingForHeader,
            ));
        };
        let sources = mandate_sources(
            self.service.document_policies(),
            client.register_id(),
            &caller.profile_id,
        );
        let started = tokio::time::Instant::now();
        let mut allowed: BTreeSet<&LocalId> = BTreeSet::new();
        let mut mandates = Vec::new();
        let mut unavailable = None;
        for (source, policies) in sources {
            let request = MandateCheckRequest {
                basis: MandateBasis::PersonContext,
                actor: MandateActor {
                    issuer: person.sign_in_issuer.clone(),
                    subject: person.subject.clone(),
                },
                party,
                mandate_source: source.clone(),
                operation,
                context: Some(token.to_owned()),
            };
            match client.check(&request, started).await {
                MandateCheckResult::Allowed(mandate) => {
                    allowed.extend(policies);
                    mandates.push(mandate);
                }
                MandateCheckResult::Refused => continue,
                MandateCheckResult::Unavailable(reason) => {
                    unavailable.get_or_insert(reason);
                }
            }
        }
        if let Some(reason) = unavailable {
            return Err(Refusal {
                error: ServiceError::Refused {
                    code: RefusalCode::MandateUnavailable,
                    check: FailedCheck::MandateCheck,
                },
                declared: None,
                remedy: Some(reason.as_str()),
            });
        }
        if !allowed.is_empty() {
            // A mandate must never release the caller's personal documents.
            return Ok((
                Representative {
                    register: acting_for.register.clone(),
                    party,
                    policies: allowed
                        .into_iter()
                        .map(|id| id.as_str().to_owned())
                        .collect(),
                },
                mandates,
            ));
        }
        Err(match operation {
            MandateOperation::List => ServiceError::Refused {
                code: RefusalCode::MandateRefused,
                check: FailedCheck::Membership,
            },
            MandateOperation::Read | MandateOperation::Download => {
                ServiceError::concealed(FailedCheck::Visibility)
            }
        }
        .into())
    }

    async fn scoped(self, headers: &HeaderMap) -> Result<(Caller, Arc<DocumentService>), Refusal> {
        let (caller, context) = self.caller(headers, DocumentRoute::Other).await?;
        Ok((caller, self.service.for_request(context, None)?))
    }

    async fn scoped_read(
        self,
        headers: &HeaderMap,
        target: ReadTarget,
    ) -> Result<(Caller, Arc<DocumentService>), Refusal> {
        let route = match target {
            ReadTarget::Download(..) => DocumentRoute::Download,
            ReadTarget::List | ReadTarget::Read(_) => DocumentRoute::Read,
        };
        let (caller, context) = self.caller(headers, route).await?;
        if !headers.contains_key(ACTING_FOR_HEADER) {
            let service = match target {
                ReadTarget::Download(..) => self.service.for_request(context, None)?,
                _ => self.service,
            };
            return Ok((caller, service));
        }
        let verified = context.as_ref().ok_or(ActingForUnsupported)?;
        let refusal = match self
            .check_mandates(headers, target.operation(), &caller, verified)
            .await
        {
            Ok(scope) => match target {
                ReadTarget::Read(None)
                | ReadTarget::Download(None, _)
                | ReadTarget::Download(_, None) => {
                    ServiceError::concealed(FailedCheck::Visibility).into()
                }
                _ => return Ok((caller, self.service.for_request(context, Some(scope))?)),
            },
            Err(refusal) => refusal,
        };
        // A context that failed validation never supplies audit facts.
        if matches!(
            refusal.error.problem(),
            ProblemCode::MandateUnavailable
                | ProblemCode::MandateRefused
                | ProblemCode::ResourceNotFound
        ) {
            self.service
                .for_request(context, None)?
                .audit_representative_read(&caller, target, Err(refusal.error.problem()))
                .await?;
        }
        Err(refusal)
    }
}

async fn authenticate_request(
    authenticator: &DocumentsAuthenticator,
    headers: &HeaderMap,
    route: DocumentRoute,
    registers: &BTreeMap<LocalId, ExternalId>,
    policies: &BTreeMap<LocalId, DocumentPolicy>,
) -> Result<(Caller, Option<VerifiedCallContext>), Refusal> {
    let token = bearer_token(headers)?;
    let (caller, context) = authenticator
        .authenticate_with_context(token, headers)
        .await
        .map_err(|refusal| match refusal {
            RequestRefusal::Authentication(refusal) => Refusal {
                error: authentication_refusal(refusal.error),
                declared: refusal.declared,
                remedy: refusal.remedy,
            },
            RequestRefusal::CallContext(error) => invalid_context(error),
        })?;

    if caller.without_scope {
        admit_without_scope(&caller, headers, route, context.is_some())?;
    }

    if route.allows_party() && headers.contains_key(ACTING_FOR_HEADER) {
        let verified = context.as_ref().ok_or_else(|| Refusal {
            error: ServiceError::Refused {
                code: RefusalCode::CallContextRequired,
                check: FailedCheck::CredentialMissing,
            },
            declared: None,
            // A configured verifier either verifies a present token or refuses it.
            remedy: headers
                .contains_key(TXN_TOKEN_HEADER)
                .then_some("call-context-key-not-configured"),
        })?;
        representative_register(headers, verified, &caller, registers, policies)?;
        if authenticator.mandate_checks.is_some() && !headers.contains_key(ACTING_FOR_ACTOR_HEADER)
        {
            return Ok((caller, context));
        }
    }

    // A matching policy alone grants no mandate.
    // Neither a stated actor nor a signed party may fall back to personal access.
    refuse_unsupported_acting_for(headers)?;
    if context
        .as_ref()
        .is_some_and(|verified| verified.acting_for.is_some())
    {
        return Err(invalid_context(
            CallContextVerificationError::MissingActingForHeader,
        ));
    }
    Ok((caller, context))
}

/// Admit a caller whose profile requires no scope to an open route, and only
/// with a call context that says where this very person signed in. Nothing
/// is looked up before this answer.
fn admit_without_scope(
    caller: &Caller,
    headers: &HeaderMap,
    route: DocumentRoute,
    verified: bool,
) -> Result<(), Refusal> {
    if !route.open_without_scope() {
        return Err(ServiceError::not_authorized(FailedCheck::Operation).into());
    }
    refuse_unsupported_acting_for(headers)?;
    if caller.sign_in_issuer().is_some() {
        return Ok(());
    }
    let check = if verified {
        FailedCheck::TokenClaims
    } else {
        FailedCheck::CredentialMissing
    };
    Err(Refusal {
        error: ServiceError::not_authorized(check),
        declared: None,
        remedy: Some(if verified {
            "call-context-names-another-caller"
        } else if headers.contains_key(TXN_TOKEN_HEADER) {
            "call-context-key-not-configured"
        } else {
            "call-context-missing"
        }),
    })
}

/// Select the register before any document lookup. Only an operator binding
/// can supply its local id, and only a policy for that id can name the caller.
fn representative_register<'a>(
    headers: &HeaderMap,
    verified: &VerifiedCallContext,
    caller: &Caller,
    registers: &'a BTreeMap<LocalId, ExternalId>,
    policies: &BTreeMap<LocalId, DocumentPolicy>,
) -> Result<&'a LocalId, Refusal> {
    let signed = verified
        .acting_for
        .as_ref()
        .map_or("", |party| party.register.as_str());
    let binding = registers
        .iter()
        .find(|(_, audience)| audience.as_str() == signed);
    // With no matching binding, check header parity only, before refusing.
    // The signed register cannot establish trust in a mandate source.
    let expected = binding.map_or(signed, |(_, audience)| audience.as_str());
    verified
        .match_acting_for_header(headers, expected)
        .map_err(invalid_context)?;
    if registers.is_empty() || verified.person().is_none() {
        return Err(ActingForUnsupported.into());
    }
    let (register, _) = binding
        .ok_or_else(|| invalid_context(CallContextVerificationError::ActingForRegisterMismatch))?;
    if mandate_sources(policies, register, &caller.profile_id).is_empty() {
        return Err(ActingForUnsupported.into());
    }
    Ok(register)
}

/// Ask once per source. Its answer covers only the policies that nominated
/// that source for this register and the caller's profile.
fn mandate_sources<'a>(
    policies: &'a BTreeMap<LocalId, DocumentPolicy>,
    register: &LocalId,
    profile: &LocalId,
) -> BTreeMap<&'a LocalId, Vec<&'a LocalId>> {
    let mut sources: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (id, policy) in policies {
        let Some(rule) = &policy.representation else {
            continue;
        };
        if &rule.register == register && rule.representative_profiles.contains(profile) {
            for source in &rule.mandate_sources {
                sources.entry(source).or_default().push(id);
            }
        }
    }
    sources
}

fn invalid_context(error: CallContextVerificationError) -> Refusal {
    Refusal {
        error: ServiceError::Refused {
            code: RefusalCode::CallContextInvalid,
            check: error.failed_check(),
        },
        declared: None,
        remedy: Some(error.reason()),
    }
}

/// The bearer token of the request, or the refusal that names what is wrong
/// with its credential: none, another scheme, or a header that is not a
/// well-formed bearer credential.
fn bearer_token(headers: &HeaderMap) -> Result<&str, ServiceError> {
    let credential = |check| ServiceError::unauthenticated(check);
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values
        .next()
        .ok_or_else(|| credential(FailedCheck::CredentialMissing))?;
    if values.next().is_some() {
        return Err(credential(FailedCheck::CredentialMalformed));
    }
    let value = value
        .to_str()
        .map_err(|_| credential(FailedCheck::CredentialMalformed))?;
    parse_bearer_token(value).map_err(|error| credential(error.failed_check()))
}

/// Map any failed check to its HTTP refusal error through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
const fn refusal_error_for_check(check: FailedCheck) -> ServiceError {
    match check.class() {
        RefusalClass::Credential => ServiceError::unauthenticated(check),
        RefusalClass::Admission => ServiceError::not_authorized(check),
        RefusalClass::Unavailable => ServiceError::KeySourceUnavailable,
    }
}

/// How authentication's refusal answers: every check maps through the shared
/// [`RefusalClass`], except a production refusal of a development-marked
/// assertion (which answers 401 `authentication.refused` while recording
/// `task-grant-claims`).
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn authentication_refusal(error: AuthenticationError) -> ServiceError {
    match error {
        AuthenticationError::DevelopmentAssertion => {
            ServiceError::unauthenticated(FailedCheck::TaskGrantClaims)
        }
        AuthenticationError::Refused(check)
        | AuthenticationError::Claims(check)
        | AuthenticationError::Profile(check) => refusal_error_for_check(check),
        AuthenticationError::Unavailable => {
            refusal_error_for_check(FailedCheck::KeySourceUnavailable)
        }
    }
}

/// The served surface: `/health`, `/ready`, and the document routes.
pub fn router(routes: DocumentRoutes) -> Router {
    unbound_router(routes.readiness.clone(), routes.posture.clone()).with_state(routes)
}

/// The whole served router, waiting for its state, so a test can read its
/// routes without a store. Add every route here.
fn unbound_router(readiness: Readiness, report: PostureReport) -> Router<DocumentRoutes> {
    let posture = report.posture();
    let probes = Router::new()
        .route(HEALTH_PATH, get(health))
        .merge(readiness_router(readiness, report));
    let limited = Router::new()
        .route(DOCUMENTS_PATH, post(reserve).get(list_documents))
        .route(RESERVATION_RECEIPTS_PATH, post(reservation_receipt))
        .route(GRANT_RECEIPTS_PATH, post(grant_receipt))
        .route(RESERVATION_SETTLEMENTS_PATH, post(settle_reservation))
        .route(GRANT_SETTLEMENTS_PATH, post(settle_grant))
        .route(DOCUMENT_PATH, get(read))
        .route(DOCUMENT_CONTENT_PATH, get(download))
        .route(DOCUMENT_GRANTS_PATH, post(issue_grant).get(document_grants))
        .route(GRANTS_PATH, get(received_grants))
        .route(GRANT_PATH, delete(revoke_grant))
        .route(DOCUMENT_ERASURE_PATH, post(request_erasure))
        .route(POLICIES_PATH, get(policies))
        .route(OPERATOR_VERIFICATION_JOBS_PATH, get(verification_jobs))
        .route(OPERATOR_VERIFICATION_JOB_PATH, get(verification_job))
        .route(OPERATOR_ERASURE_JOBS_PATH, get(erasure_jobs))
        .route(OPERATOR_ERASURE_JOB_PATH, get(erasure_job))
        .route(OPERATOR_HOOK_DELIVERIES_PATH, get(hook_deliveries))
        .route(OPERATOR_HOOK_DELIVERY_PATH, get(hook_delivery))
        .route(
            OPERATOR_VERIFICATION_JOB_REPLAY_PATH,
            post(replay_verification_job),
        )
        .route(
            OPERATOR_VERIFICATION_JOB_DISCARD_PATH,
            post(discard_verification_job),
        )
        .route(OPERATOR_ERASURE_JOB_REPLAY_PATH, post(replay_erasure_job))
        .route(OPERATOR_ERASURE_JOB_DISCARD_PATH, post(discard_erasure_job))
        .route(
            OPERATOR_HOOK_DELIVERY_REPLAY_PATH,
            post(replay_hook_delivery),
        )
        .route(
            OPERATOR_HOOK_DELIVERY_DISCARD_PATH,
            post(discard_hook_delivery),
        )
        .merge(probes);
    let unlimited = Router::new().route(UPLOAD_CONTENT_PATH, put(upload));
    finish(limited, unlimited, posture)
}

/// An id in a path. One that is not an id names nothing, and the answer
/// does not say whether anything exists.
fn identifier(text: &str) -> Result<Uuid, ServiceError> {
    Uuid::parse_str(text).map_err(|_| ServiceError::concealed(FailedCheck::Visibility))
}

/// The event and delivery ids of a hook delivery path. A delivery id is a
/// hook id; one outside that grammar names nothing, like a malformed path
/// id.
fn delivery_key(event_id: &str, delivery_id: String) -> Result<(Uuid, LocalId), ServiceError> {
    let event_id = identifier(event_id)?;
    let delivery_id =
        LocalId::new(delivery_id).map_err(|_| ServiceError::concealed(FailedCheck::Visibility))?;
    Ok((event_id, delivery_id))
}

/// A failed operation, and the values the deployment declared about it when
/// it is a scope refusal. The values go to the operator's log line only.
pub(crate) struct Refusal {
    error: ServiceError,
    declared: Option<DeclaredScope>,
    /// The sentence that names the setting a verifier refusal involves, for
    /// the log line only.
    remedy: Option<&'static str>,
}

impl From<ServiceError> for Refusal {
    fn from(error: ServiceError) -> Self {
        Self {
            error,
            declared: None,
            remedy: None,
        }
    }
}

impl From<ActingForUnsupported> for Refusal {
    fn from(error: ActingForUnsupported) -> Self {
        ServiceError::Refused {
            code: RefusalCode::ActingForUnsupported,
            check: error.failed_check(),
        }
        .into()
    }
}

impl From<ProblemCode> for Refusal {
    fn from(problem: ProblemCode) -> Self {
        ServiceError::from(problem).into()
    }
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(refusal_response)
}

/// Record the check without exposing it through the development renderer.
#[derive(Clone)]
struct OperatorOnlyRefusal(RefusalNote);

pub(crate) fn refusal_note(response: &Response) -> Option<RefusalNote> {
    let extensions = response.extensions();
    extensions.get::<RefusalNote>().copied().or_else(|| {
        extensions
            .get::<OperatorOnlyRefusal>()
            .map(|private| private.0)
    })
}

/// The remedy the log line of a scope refusal carries.
const SCOPE_REMEDY: &str = "issue the access profile's required scope to the client, or set scopeClaim on the issuer entry to the claim the issuer emits";

/// Render the answer to a failed operation. A refusal of authority puts its
/// check in the response's extensions, which are never serialized, for the
/// layer that records it; the bytes of the answer are those of its problem.
fn refusal_response(refusal: Refusal) -> Response {
    let error = refusal.error;
    let current_generation = if let ServiceError::GenerationMismatch { current } = error {
        Some(current)
    } else {
        None
    };
    let problem = error.problem();
    let mut response = problem_response_naming(problem, current_generation);
    if let Some(declared) = refusal.declared {
        response.extensions_mut().insert(declared);
    }
    if let Some(check) = error.failed_check() {
        let note = RefusalNote::new(check);
        let note = match refusal.remedy {
            Some(remedy) => note.with_remedy(remedy),
            None if check == FailedCheck::Scope => note.with_remedy(SCOPE_REMEDY),
            _ => note,
        };
        if problem == ProblemCode::CallContextInvalid {
            response.extensions_mut().insert(OperatorOnlyRefusal(note));
        } else {
            response.extensions_mut().insert(note);
        }
    }
    response
}

/// The idempotency key a creating request carries: present, bounded, and
/// graphical, so it can never smuggle a header-breaking byte.
fn idempotency_key(headers: &HeaderMap) -> Result<&str, ProblemCode> {
    registry_platform_httpsec::extract_idempotency_key(headers)
        .map_err(|_| ProblemCode::IdempotencyKeyInvalid)
}

/// The whole body of `request`, under the default body limit the router
/// applies. A handler calls this only after it verifies the caller, so an
/// unauthenticated request is refused before any of its body is read.
async fn buffered(request: Request) -> Result<Bytes, ProblemCode> {
    Bytes::from_request(request, &())
        .await
        .map_err(|rejection| match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => ProblemCode::RequestBodyTooLarge,
            _ => ProblemCode::RequestInvalid,
        })
}

/// A JSON request body, read only after the caller is verified. A body
/// that is not JSON is `request.invalid`; JSON of the wrong shape is
/// `request.unprocessable`.
fn json_body<T: DeserializeOwned>(headers: &HeaderMap, body: &[u8]) -> Result<T, ProblemCode> {
    let is_json = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(ProblemCode::RequestUnsupportedMediaType);
    }
    serde_json::from_slice(body).map_err(|error| match error.classify() {
        serde_json::error::Category::Data => ProblemCode::RequestUnprocessable,
        _ => ProblemCode::RequestInvalid,
    })
}

/// The query of a list route: an optional cursor and page size, and
/// nothing else.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<String>,
}

fn page(uri: &Uri) -> Result<PageRequest, ProblemCode> {
    let Query(query) =
        Query::<PageQuery>::try_from_uri(uri).map_err(|_| ProblemCode::RequestInvalid)?;
    PageRequest::parse(query.cursor.as_deref(), query.limit.as_deref())
}

/// The query of an operator list route: a page, an optional state to
/// filter on, and nothing else.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkQuery {
    cursor: Option<String>,
    limit: Option<String>,
    state: Option<String>,
}

fn work_page(uri: &Uri) -> Result<(PageRequest, Option<WorkState>), ProblemCode> {
    let Query(query) =
        Query::<WorkQuery>::try_from_uri(uri).map_err(|_| ProblemCode::RequestInvalid)?;
    let state = query
        .state
        .map(|text| WorkState::from_str_exact(&text).ok_or(ProblemCode::RequestInvalid))
        .transpose()?;
    let page = PageRequest::parse(query.cursor.as_deref(), query.limit.as_deref())?;
    Ok((page, state))
}

async fn reserve(State(routes): State<DocumentRoutes>, request: Request) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let key = idempotency_key(&headers)?;
            let request: ReserveDocumentRequest = json_body(&headers, &buffered(request).await?)?;
            let view = service.reserve(&caller, key, &request).await?;
            let location = format!("{DOCUMENTS_PATH}/{}", view.document.id);
            Ok((StatusCode::CREATED, [(LOCATION, location)], Json(view)).into_response())
        }
        .await,
    )
}

async fn reservation_receipt(State(routes): State<DocumentRoutes>, request: Request) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let key = idempotency_key(&headers)?;
            let request: ReserveDocumentRequest = json_body(&headers, &buffered(request).await?)?;
            Ok(Json(service.reservation_receipt(&caller, key, &request).await?).into_response())
        }
        .await,
    )
}

async fn grant_receipt(
    State(routes): State<DocumentRoutes>,
    Path(document_id): Path<String>,
    request: Request,
) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let document_id = identifier(&document_id)?;
            let key = idempotency_key(&headers)?;
            let request: IssueGrantRequest = json_body(&headers, &buffered(request).await?)?;
            Ok(Json(
                service
                    .grant_receipt(&caller, key, document_id, &request)
                    .await?,
            )
            .into_response())
        }
        .await,
    )
}

async fn settle_reservation(State(routes): State<DocumentRoutes>, request: Request) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let key = idempotency_key(&headers)?;
            let request: ReserveDocumentRequest = json_body(&headers, &buffered(request).await?)?;
            Ok(Json(service.settle_reservation(&caller, key, &request).await?).into_response())
        }
        .await,
    )
}

async fn settle_grant(
    State(routes): State<DocumentRoutes>,
    Path(document_id): Path<String>,
    request: Request,
) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let document_id = identifier(&document_id)?;
            let key = idempotency_key(&headers)?;
            let request: IssueGrantRequest = json_body(&headers, &buffered(request).await?)?;
            Ok(Json(
                service
                    .settle_grant(&caller, key, document_id, &request)
                    .await?,
            )
            .into_response())
        }
        .await,
    )
}

async fn list_documents(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, service) = routes.scoped_read(&headers, ReadTarget::List).await?;
            let page = match page(&uri) {
                Ok(page) => page,
                Err(problem) => {
                    if headers.contains_key(ACTING_FOR_HEADER) {
                        service
                            .audit_representative_read(&caller, ReadTarget::List, Err(problem))
                            .await?;
                    }
                    return Err(problem.into());
                }
            };
            Ok(Json(service.list(&caller, &page).await?).into_response())
        }
        .await,
    )
}

async fn read(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(document_id): Path<String>,
) -> Response {
    answer(
        async {
            let id = identifier(&document_id);
            let (caller, service) = routes
                .scoped_read(&headers, ReadTarget::Read(id.ok()))
                .await?;
            let view = service.read(&caller, id?).await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn upload(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(upload_id): Path<String>,
    body: Body,
) -> Response {
    answer(
        async {
            let (caller, service) = routes.scoped(&headers).await?;
            let upload_id = identifier(&upload_id)?;
            let content_type = headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            let content_length = headers
                .get(CONTENT_LENGTH)
                .map(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|text| text.parse::<u64>().ok())
                        .ok_or(ProblemCode::RequestInvalid)
                })
                .transpose()?;
            let outcome = service
                .put_content(
                    &caller,
                    upload_id,
                    content_type,
                    content_length,
                    body.into_data_stream(),
                )
                .await?;
            Ok(Json(outcome.into_view()).into_response())
        }
        .await,
    )
}

async fn download(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path((document_id, version_id)): Path<(String, String)>,
) -> Response {
    answer(
        async {
            let document = identifier(&document_id);
            let version = identifier(&version_id);
            let target = ReadTarget::Download(document.ok(), version.ok());
            let (caller, service) = routes.scoped_read(&headers, target).await?;
            let content = service.download(&caller, document?, version?).await?;
            Ok((
                StatusCode::OK,
                [
                    (CONTENT_TYPE, content.media_type),
                    (CONTENT_LENGTH, content.length.to_string()),
                    (CONTENT_DISPOSITION, "attachment".to_owned()),
                ],
                Body::from_stream(content.body),
            )
                .into_response())
        }
        .await,
    )
}

async fn issue_grant(
    State(routes): State<DocumentRoutes>,
    Path(document_id): Path<String>,
    request: Request,
) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let document_id = identifier(&document_id)?;
            let key = idempotency_key(&headers)?;
            let request: IssueGrantRequest = json_body(&headers, &buffered(request).await?)?;
            let view = service
                .issue_grant(&caller, key, document_id, &request)
                .await?;
            let location = format!("{GRANTS_PATH}/{}", view.id);
            Ok((StatusCode::CREATED, [(LOCATION, location)], Json(view)).into_response())
        }
        .await,
    )
}

async fn document_grants(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(document_id): Path<String>,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let document_id = identifier(&document_id)?;
            let page = page(&uri)?;
            Ok(Json(
                routes
                    .service
                    .document_grants(&caller, document_id, &page)
                    .await?,
            )
            .into_response())
        }
        .await,
    )
}

async fn received_grants(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes
                .caller(&headers, DocumentRoute::ReceivedGrants)
                .await?;
            let page = page(&uri)?;
            Ok(Json(routes.service.received_grants(&caller, &page).await?).into_response())
        }
        .await,
    )
}

async fn revoke_grant(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(grant_id): Path<String>,
) -> Response {
    answer(
        async {
            let (caller, service) = routes.scoped(&headers).await?;
            let view = service
                .revoke_grant(&caller, identifier(&grant_id)?)
                .await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn request_erasure(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(document_id): Path<String>,
) -> Response {
    answer(
        async {
            let (caller, service) = routes.scoped(&headers).await?;
            let view = service
                .request_erasure(&caller, identifier(&document_id)?)
                .await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn verification_jobs(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let (page, state) = work_page(&uri)?;
            let listed = routes
                .service
                .verification_jobs(&scope, state, &page)
                .await?;
            Ok(Json(listed).into_response())
        }
        .await,
    )
}

async fn verification_job(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(version_id): Path<String>,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let view = routes
                .service
                .verification_job(&scope, identifier(&version_id)?)
                .await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn erasure_jobs(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let (page, state) = work_page(&uri)?;
            let listed = routes.service.erasure_jobs(&scope, state, &page).await?;
            Ok(Json(listed).into_response())
        }
        .await,
    )
}

async fn erasure_job(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path(version_id): Path<String>,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let view = routes
                .service
                .erasure_job(&scope, identifier(&version_id)?)
                .await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn hook_deliveries(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let (page, state) = work_page(&uri)?;
            let listed = routes.service.hook_deliveries(&scope, state, &page).await?;
            Ok(Json(listed).into_response())
        }
        .await,
    )
}

async fn hook_delivery(
    State(routes): State<DocumentRoutes>,
    headers: HeaderMap,
    Path((event_id, delivery_id)): Path<(String, String)>,
) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            let scope = routes.service.operator_scope(&caller)?;
            let (event_id, delivery_id) = delivery_key(&event_id, delivery_id)?;
            let view = routes
                .service
                .hook_delivery(&scope, event_id, delivery_id)
                .await?;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

/// Replay or discard the item `item` names, as an operator of its policy.
/// The caller is verified and its operator scope resolved before the path,
/// the key, or the body is read; the item is hidden from any caller that
/// cannot read it before anything about the request is checked against it.
async fn operator_action(
    routes: DocumentRoutes,
    request: Request,
    action: OperatorAction,
    item: impl FnOnce() -> Result<WorkItem, ServiceError>,
) -> Response {
    answer(
        async {
            let headers = request.headers().clone();
            let (caller, service) = routes.scoped(&headers).await?;
            let scope = service.operator_scope(&caller)?;
            let item = item()?;
            let key = idempotency_key(&headers)?.to_owned();
            let body: OperatorActionRequest = json_body(&headers, &buffered(request).await?)?;
            body.check()?;
            // The action runs as its own task, so a caller that goes away
            // cannot stop it between a committed change and its journal
            // response and key.
            let view = tokio::spawn(async move {
                service
                    .act(&caller, &scope, &key, &item, action, &body)
                    .await
            })
            .await
            .map_err(|_| ServiceError::from(ProblemCode::ServiceUnavailable))??;
            Ok(Json(view).into_response())
        }
        .await,
    )
}

async fn replay_verification_job(
    State(routes): State<DocumentRoutes>,
    Path(version_id): Path<String>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Replay, || {
        identifier(&version_id).map(WorkItem::Verification)
    })
    .await
}

async fn discard_verification_job(
    State(routes): State<DocumentRoutes>,
    Path(version_id): Path<String>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Discard, || {
        identifier(&version_id).map(WorkItem::Verification)
    })
    .await
}

async fn replay_erasure_job(
    State(routes): State<DocumentRoutes>,
    Path(version_id): Path<String>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Replay, || {
        identifier(&version_id).map(WorkItem::Erasure)
    })
    .await
}

async fn discard_erasure_job(
    State(routes): State<DocumentRoutes>,
    Path(version_id): Path<String>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Discard, || {
        identifier(&version_id).map(WorkItem::Erasure)
    })
    .await
}

fn hook_item(event_id: &str, delivery_id: String) -> Result<WorkItem, ServiceError> {
    let (event_id, delivery_id) = delivery_key(event_id, delivery_id)?;
    Ok(WorkItem::Hook {
        event_id,
        delivery_id,
    })
}

async fn replay_hook_delivery(
    State(routes): State<DocumentRoutes>,
    Path((event_id, delivery_id)): Path<(String, String)>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Replay, || {
        hook_item(&event_id, delivery_id)
    })
    .await
}

async fn discard_hook_delivery(
    State(routes): State<DocumentRoutes>,
    Path((event_id, delivery_id)): Path<(String, String)>,
    request: Request,
) -> Response {
    operator_action(routes, request, OperatorAction::Discard, || {
        hook_item(&event_id, delivery_id)
    })
    .await
}

async fn policies(State(routes): State<DocumentRoutes>, headers: HeaderMap) -> Response {
    answer(
        async {
            let (caller, _context) = routes.caller(&headers, DocumentRoute::Other).await?;
            Ok(Json(routes.service.placeable_policies(&caller)).into_response())
        }
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::{
        authenticator, authenticator_without_scopes, citizen_claims, context_headers, context_keys,
        direct_context_headers, token, token_without_scopes, AUDIENCE,
    };
    use axum::body::{to_bytes, Body};
    use axum::http::{HeaderMap, Request};
    use registry_documents_core::ProblemDocument;
    use registry_platform_oidc::call_context::{
        ActingForContext, ACTING_FOR_ACTOR_HEADER, TXN_TOKEN_HEADER,
    };
    use tower::ServiceExt as _;

    /// The boundary layers over the probes alone: what every route shares,
    /// without a database behind it.
    fn shell() -> Router {
        shell_answering_ready(true)
    }

    fn shell_answering_ready(ready: bool) -> Router {
        finish(
            Router::new()
                .route(HEALTH_PATH, get(health))
                .merge(readiness_router(
                    Readiness::Fixed(ready),
                    PostureReport::new(crate::config::DEFAULT_POSTURE),
                )),
            Router::new(),
            Posture::Production,
        )
    }

    #[test]
    fn the_openapi_document_names_every_served_route_and_problem() {
        let document: serde_json::Value = serde_json::from_str(include_str!(
            "../../../products/documents/generated/registry-documents.openapi.json"
        ))
        .unwrap();
        let posture = PostureReport::new(crate::config::DEFAULT_POSTURE);
        registry_platform_testing::assert_routes_match_openapi(
            &unbound_router(Readiness::Fixed(true), posture),
            &document,
        );
        registry_platform_testing::assert_problems_match_openapi(
            ProblemCode::ALL
                .iter()
                .map(|problem| (problem.code(), problem.http_status())),
            &["request.not-found"],
            &document,
        );
    }

    async fn call(method: &str, uri: &str, body: Body) -> Response {
        shell()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// Assert the response is exactly the pinned problem and hand back its
    /// headers.
    async fn expect_problem(response: Response, expected: ProblemCode) -> HeaderMap {
        assert_eq!(response.status().as_u16(), expected.http_status());
        let headers = response.headers().clone();
        assert_eq!(
            headers.get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store");
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let document: ProblemDocument = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document.problem(), Some(expected));
        assert!(!document.trace_id.is_empty());
        headers
    }

    #[tokio::test]
    async fn health_answers_without_a_credential() {
        let response = call("GET", HEALTH_PATH, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn ready_answers_without_a_credential_when_the_store_and_audit_are_ready() {
        let response = call("GET", READY_PATH, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "status": "ready", "posture": "production", "developmentSettings": [],
            })
        );
    }

    #[tokio::test]
    async fn ready_answers_unavailable_while_the_store_or_audit_is_not_ready() {
        let response = shell_answering_ready(false)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(READY_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::ServiceUnavailable).await;
        assert_eq!(headers.get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn another_method_on_ready_is_refused() {
        expect_problem(
            call("POST", READY_PATH, Body::empty()).await,
            ProblemCode::RequestMethodNotAllowed,
        )
        .await;
    }

    #[tokio::test]
    async fn every_other_route_is_not_found() {
        for path in ["/", "/ready/extra", "/metrics", "/health/extra"] {
            expect_problem(
                call("GET", path, Body::empty()).await,
                ProblemCode::RequestNotFound,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn another_method_on_health_is_refused() {
        expect_problem(
            call("POST", HEALTH_PATH, Body::empty()).await,
            ProblemCode::RequestMethodNotAllowed,
        )
        .await;
    }

    #[tokio::test]
    async fn the_trace_is_echoed_on_a_refusal() {
        let response = shell()
            .oneshot(
                Request::builder()
                    .uri("/unknown")
                    .header(
                        "traceparent",
                        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::RequestNotFound).await;
        assert!(headers.contains_key("traceparent"));
    }

    #[test]
    fn framework_rejections_become_request_problems() {
        for (status, expected) in [
            (StatusCode::BAD_REQUEST, ProblemCode::RequestInvalid),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                ProblemCode::RequestBodyTooLarge,
            ),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ProblemCode::RequestUnsupportedMediaType,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                ProblemCode::RequestUnprocessable,
            ),
        ] {
            let response =
                normalize_framework_rejection(status.into_response(), framework_rejection_problem);
            assert_eq!(response.status().as_u16(), expected.http_status());
            assert_eq!(
                response.headers().get(CONTENT_TYPE).unwrap(),
                "application/problem+json"
            );
        }
    }

    #[test]
    fn a_credential_refusal_carries_the_bearer_challenge() {
        let response = problem_response(ProblemCode::AuthenticationRefused);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let response = problem_response(ProblemCode::ProfileNotAuthorized);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
    }

    fn authorization(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, value.parse().unwrap());
        headers
    }

    #[test]
    fn a_credential_refusal_names_what_is_wrong_with_the_credential() {
        let check = |headers: &HeaderMap| bearer_token(headers).unwrap_err().failed_check();
        assert_eq!(
            check(&HeaderMap::new()),
            Some(FailedCheck::CredentialMissing)
        );
        assert_eq!(
            check(&authorization("Basic dXNlcjpwYXNz")),
            Some(FailedCheck::CredentialMissing)
        );
        for malformed in ["Bearer", "Bearer  token", "Bearer a b"] {
            assert_eq!(
                check(&authorization(malformed)),
                Some(FailedCheck::CredentialMalformed),
                "{malformed}"
            );
        }
        let mut unreadable = HeaderMap::new();
        unreadable.insert(AUTHORIZATION, b"Bearer \xff".as_slice().try_into().unwrap());
        assert_eq!(check(&unreadable), Some(FailedCheck::CredentialMalformed));
        assert_eq!(bearer_token(&authorization("bearer abc")), Ok("abc"));
    }

    #[test]
    fn a_refusal_answers_the_bytes_of_its_problem_and_carries_its_note_apart() {
        for (error, problem) in [
            (
                ServiceError::concealed(FailedCheck::Visibility),
                ProblemCode::ResourceNotFound,
            ),
            (
                ServiceError::not_authorized(FailedCheck::Scope),
                ProblemCode::ProfileNotAuthorized,
            ),
            (
                ServiceError::unauthenticated(FailedCheck::TokenSignature),
                ProblemCode::AuthenticationRefused,
            ),
            (
                ServiceError::KeySourceUnavailable,
                ProblemCode::ServiceUnavailable,
            ),
        ] {
            let response = refusal_response(error.into());
            let plain = problem_response(problem);
            assert_eq!(response.status(), plain.status());
            // Each answer is under its own server-created trace.
            for (name, value) in plain.headers() {
                if name != "traceparent" && name != "tracestate" {
                    assert_eq!(response.headers().get(name), Some(value), "{name}");
                }
            }
            let note = response.extensions().get::<RefusalNote>().unwrap();
            assert_eq!(Some(note.check), error.failed_check());
            assert_eq!(
                note.remedy.is_some(),
                note.check == FailedCheck::Scope,
                "only a scope refusal carries a remedy"
            );
        }
        let plain = refusal_response(ProblemCode::RequestInvalid.into());
        assert!(plain.extensions().get::<RefusalNote>().is_none());
    }

    #[test]
    fn a_path_id_that_is_not_an_id_names_nothing() {
        assert_eq!(
            identifier("not-a-uuid"),
            Err(ServiceError::concealed(FailedCheck::Visibility))
        );
        assert!(identifier(&Uuid::nil().to_string()).is_ok());
    }

    #[test]
    fn the_idempotency_key_is_present_bounded_and_graphical() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(IDEMPOTENCY_KEY_HEADER, value.parse().unwrap());
            headers
        };
        assert_eq!(
            idempotency_key(&HeaderMap::new()),
            Err(ProblemCode::IdempotencyKeyInvalid)
        );
        let mut duplicate = with("key-one");
        duplicate.append(IDEMPOTENCY_KEY_HEADER, "key-two".parse().unwrap());
        assert_eq!(
            idempotency_key(&duplicate),
            Err(ProblemCode::IdempotencyKeyInvalid)
        );
        for refused in ["", "a key with spaces", &"k".repeat(257)] {
            assert_eq!(
                idempotency_key(&with(refused)),
                Err(ProblemCode::IdempotencyKeyInvalid),
                "{refused}"
            );
        }
        assert_eq!(
            idempotency_key(&with(&"k".repeat(256))),
            Ok("k".repeat(256).as_str())
        );
    }

    #[test]
    fn a_json_body_is_parsed_only_as_json() {
        let json = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, value.parse().unwrap());
            headers
        };
        let parsed: Result<serde_json::Value, _> =
            json_body(&json("application/json; charset=utf-8"), b"{}");
        assert!(parsed.is_ok());
        assert_eq!(
            json_body::<serde_json::Value>(&json("text/plain"), b"{}").unwrap_err(),
            ProblemCode::RequestUnsupportedMediaType
        );
        assert_eq!(
            json_body::<serde_json::Value>(&HeaderMap::new(), b"{}").unwrap_err(),
            ProblemCode::RequestUnsupportedMediaType
        );
        assert_eq!(
            json_body::<serde_json::Value>(&json("application/json"), b"{").unwrap_err(),
            ProblemCode::RequestInvalid
        );
        assert_eq!(
            json_body::<IssueGrantRequest>(&json("application/json"), b"{\"versionId\": 1}")
                .unwrap_err(),
            ProblemCode::RequestUnprocessable
        );
    }

    #[test]
    fn a_page_query_names_only_a_cursor_and_a_limit() {
        assert!(page(&"/v1/documents".parse().unwrap()).is_ok());
        assert_eq!(
            page(&"/v1/documents?limit=10".parse().unwrap())
                .unwrap()
                .limit,
            10
        );
        for refused in [
            "/v1/documents?limit=0",
            "/v1/documents?other=1",
            "/v1/documents?cursor=zz",
        ] {
            assert_eq!(
                page(&refused.parse().unwrap()).unwrap_err(),
                ProblemCode::RequestInvalid,
                "{refused}"
            );
        }
    }

    #[test]
    fn service_unavailable_tells_the_caller_when_to_retry() {
        let response = problem_response(ProblemCode::ServiceUnavailable);
        assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    /// A route that authenticates the bearer token as every document route
    /// does and answers the profile it resolved, under `posture`'s boundary.
    fn authenticating_shell(posture: Posture) -> Router {
        let peer_policy = match posture {
            Posture::Production => registry_platform_oidc::PeerPolicy::RefuseDevelopmentPeer,
            Posture::Development => registry_platform_oidc::PeerPolicy::AcceptDevelopmentPeer,
        };
        authenticating_shell_with(authenticator().with_peer_policy(peer_policy), posture)
    }

    async fn who(posture: Posture, claims: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let response = authenticating_shell(posture)
            .oneshot(
                Request::builder()
                    .uri("/who")
                    .header(
                        "authorization",
                        format!("Bearer {}", crate::auth::tests::token(claims)),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // The trace names one request, so no two answers share it.
        if let Some(members) = body.as_object_mut() {
            members.remove("traceId");
        }
        (status, body)
    }

    #[tokio::test]
    async fn the_development_body_names_the_failed_check_and_production_does_not() {
        let mut forged = crate::auth::tests::citizen_claims();
        forged["iss"] = serde_json::json!("https://other.example.test");
        let mut answers = Vec::new();
        for posture in [Posture::Production, Posture::Development] {
            let (status, body) = who(posture, forged.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{posture:?}");
            answers.push(body);
        }
        let [production, mut development] = <[_; 2]>::try_from(answers).unwrap();
        assert!(production.get("failedCheck").is_none(), "{production:?}");
        assert_eq!(
            development.as_object_mut().unwrap().remove("failedCheck"),
            Some(serde_json::json!(FailedCheck::TokenIssuer.as_str()))
        );
        assert_eq!(
            development, production,
            "the development body adds failedCheck and nothing else"
        );
    }

    #[tokio::test]
    async fn the_same_token_reaches_the_same_profile_in_both_postures() {
        let claims = crate::auth::tests::citizen_claims();
        let production = who(Posture::Production, claims.clone()).await;
        let development = who(Posture::Development, claims).await;
        assert_eq!(production, development);
        assert_eq!(production.0, StatusCode::OK);
        assert_eq!(production.1["profile"], "citizen");

        // A token no profile lists is refused the same way in both postures,
        // and development alone says which check refused it.
        let mut unprofiled = crate::auth::tests::citizen_claims();
        unprofiled["azp"] = serde_json::json!("unprofiled-client");
        let (production_status, production_body) =
            who(Posture::Production, unprofiled.clone()).await;
        let (development_status, mut development_body) =
            who(Posture::Development, unprofiled).await;
        assert_eq!(production_status, StatusCode::FORBIDDEN);
        assert_eq!(production_status, development_status);
        assert_eq!(
            development_body
                .as_object_mut()
                .unwrap()
                .remove("failedCheck"),
            Some(serde_json::json!(FailedCheck::AccessProfile.as_str()))
        );
        assert_eq!(development_body, production_body);
    }

    #[tokio::test]
    async fn a_refusal_the_verifier_explains_reaches_the_log_note_with_its_remedy() {
        let response = authenticating_shell(Posture::Production)
            .oneshot(
                Request::builder()
                    .uri("/who")
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            crate::auth::tests::jwt_typed(crate::auth::tests::citizen_claims())
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let note = response
            .extensions()
            .get::<RefusalNote>()
            .expect("the refusal is recorded with a note");
        assert_eq!(note.check, FailedCheck::TokenType);
        assert!(
            note.remedy
                .is_some_and(|remedy| remedy.contains("accessTokenType")),
            "{:?}",
            note.remedy
        );
    }

    #[tokio::test]
    async fn production_refuses_a_development_marked_token_and_development_admits_it() {
        let mut marked = crate::auth::tests::citizen_claims();
        marked[registry_platform_oidc::POSTURE_CLAIM] = serde_json::json!("development");
        let token = crate::auth::tests::token(marked);

        let prod_response = authenticating_shell(Posture::Production)
            .oneshot(
                Request::builder()
                    .uri("/who")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prod_response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            prod_response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer")
        );
        let note = prod_response
            .extensions()
            .get::<RefusalNote>()
            .copied()
            .expect("the refusal records a check");
        assert_eq!(note.check, FailedCheck::TaskGrantClaims);
        let bytes = to_bytes(prod_response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "authentication.refused");
        assert!(
            body.get("failedCheck").is_none(),
            "production body must not gain failedCheck: {body}"
        );

        let dev_response = authenticating_shell(Posture::Development)
            .oneshot(
                Request::builder()
                    .uri("/who")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dev_response.status(), StatusCode::OK);
        let bytes = to_bytes(dev_response.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["profile"], "citizen");
    }

    fn authenticating_shell_with(
        authenticator: DocumentsAuthenticator,
        posture: Posture,
    ) -> Router {
        authenticating_routes(authenticator, posture).layer(name_failed_check(posture))
    }

    fn authenticating_routes(authenticator: DocumentsAuthenticator, posture: Posture) -> Router {
        async fn who(
            State(authenticator): State<Arc<DocumentsAuthenticator>>,
            method: axum::http::Method,
            path: axum::extract::MatchedPath,
            headers: HeaderMap,
        ) -> Response {
            answer(
                async {
                    let route = match path.as_str() {
                        _ if method != axum::http::Method::GET => DocumentRoute::Other,
                        DOCUMENTS_PATH | DOCUMENT_PATH => DocumentRoute::Read,
                        DOCUMENT_CONTENT_PATH => DocumentRoute::Download,
                        _ => DocumentRoute::Other,
                    };
                    let (caller, _context) = authenticate_request(
                        &authenticator,
                        &headers,
                        route,
                        &BTreeMap::new(),
                        &BTreeMap::new(),
                    )
                    .await?;
                    if path.as_str() == DOCUMENT_PATH {
                        return Err(ServiceError::concealed(FailedCheck::Visibility).into());
                    }
                    Ok(
                        Json(serde_json::json!({"profile": caller.profile_id.as_str()}))
                            .into_response(),
                    )
                }
                .await,
            )
        }
        finish(
            Router::new()
                .route("/who", get(who))
                .route(DOCUMENTS_PATH, get(who).post(who))
                .route(DOCUMENT_PATH, get(who))
                .route(DOCUMENT_CONTENT_PATH, get(who))
                .with_state(Arc::new(authenticator)),
            Router::new(),
            posture,
        )
    }

    async fn context_request(
        app: &Router,
        method: &str,
        uri: &str,
        bearer: &str,
        headers: HeaderMap,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        request.headers_mut().extend(headers);
        app.clone().oneshot(request).await.unwrap()
    }

    async fn expect_refusal(response: Response, code: ProblemCode, check: FailedCheck) {
        assert_eq!(refusal_note(&response).map(|note| note.check), Some(check));
        assert_eq!(
            response.extensions().get::<RefusalNote>().is_none(),
            code == ProblemCode::CallContextInvalid
        );
        let headers = expect_problem(response, code).await;
        assert_eq!(
            headers.contains_key(WWW_AUTHENTICATE),
            code == ProblemCode::AuthenticationRefused
        );
    }

    #[tokio::test]
    async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
        let bearer = token(citizen_claims());
        for key in [None, Some(context_keys().1)] {
            let app = authenticating_shell_with(
                authenticator().with_call_context_verifier(key),
                Posture::Production,
            );
            for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                let mut headers = HeaderMap::new();
                headers.insert(name, "party-canary".parse().unwrap());
                let response =
                    context_request(&app, "POST", DOCUMENTS_PATH, &bearer, headers).await;
                expect_refusal(
                    response,
                    ProblemCode::ActingForUnsupported,
                    FailedCheck::Operation,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn documents_bare_party_header_on_representative_route_is_call_context_required() {
        let bearer = token(citizen_claims());
        for key in [None, Some(context_keys().1)] {
            let app = authenticating_shell_with(
                authenticator().with_call_context_verifier(key),
                Posture::Production,
            );
            for uri in [
                DOCUMENTS_PATH,
                "/v1/documents/id",
                "/v1/documents/id/versions/version/content",
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(ACTING_FOR_HEADER, Uuid::nil().to_string().parse().unwrap());
                let response = context_request(&app, "GET", uri, &bearer, headers).await;
                expect_refusal(
                    response,
                    ProblemCode::CallContextRequired,
                    FailedCheck::CredentialMissing,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn invalid_call_context_follows_bearer_checks_and_requires_a_key() {
        let bearer = token(citizen_claims());
        let mut headers = HeaderMap::new();
        headers.insert(TXN_TOKEN_HEADER, "malformed-canary".parse().unwrap());
        let unkeyed = authenticating_shell_with(authenticator(), Posture::Production);
        let response =
            context_request(&unkeyed, "GET", DOCUMENTS_PATH, &bearer, headers.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);

        let app = authenticating_shell_with(
            authenticator().with_call_context_verifier(Some(context_keys().1)),
            Posture::Production,
        );
        let bad = context_request(&app, "GET", DOCUMENTS_PATH, "bad-bearer", headers.clone()).await;
        expect_refusal(
            bad,
            ProblemCode::AuthenticationRefused,
            FailedCheck::CredentialMalformed,
        )
        .await;
        let mut claims = citizen_claims();
        claims["scope"] = serde_json::json!("documents:other");
        let unscoped =
            context_request(&app, "GET", DOCUMENTS_PATH, &token(claims), headers.clone()).await;
        expect_refusal(
            unscoped,
            ProblemCode::ProfileNotAuthorized,
            FailedCheck::Scope,
        )
        .await;

        let response = context_request(&app, "GET", DOCUMENTS_PATH, &bearer, headers).await;
        assert_eq!(
            refusal_note(&response).and_then(|note| note.remedy),
            Some("malformed-token")
        );
        expect_refusal(
            response,
            ProblemCode::CallContextInvalid,
            FailedCheck::CredentialMalformed,
        )
        .await;
    }

    #[tokio::test]
    async fn invalid_call_context_is_operator_only_even_in_development() {
        use crate::metrics::{count_requests, Metrics, Sampled};
        use tracing::instrument::WithSubscriber as _;

        let bearer = token(citizen_claims());
        let mut headers = HeaderMap::new();
        headers.insert(TXN_TOKEN_HEADER, "malformed-canary".parse().unwrap());
        headers.insert(
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
                .parse()
                .unwrap(),
        );
        let mut bodies = Vec::new();
        for posture in [Posture::Production, Posture::Development] {
            let metrics = Arc::new(Metrics::default());
            let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
            let app = authenticating_routes(
                authenticator().with_call_context_verifier(Some(context_keys().1)),
                posture,
            )
            .layer(middleware::from_fn_with_state(
                Arc::clone(&metrics),
                count_requests,
            ))
            .layer(name_failed_check(posture));
            let response = context_request(&app, "GET", DOCUMENTS_PATH, &bearer, headers.clone())
                .with_subscriber(logs.subscriber())
                .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
            let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let problem: ProblemDocument = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem.problem(), Some(ProblemCode::CallContextInvalid));
            assert_eq!(problem.trace_id, "0af7651916cd43dd8448eb211c80319c");
            assert!(problem.current_generation.is_none());
            bodies.push(bytes);

            let text = logs.text();
            let mut lines = text.lines().filter(|line| line.contains("request refused"));
            let line: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
            assert!(lines.next().is_none());
            assert_eq!(line["fields"]["failed_check"], "credential-malformed");
            assert_eq!(line["fields"]["remedy"], "malformed-token");
            let counts = metrics.render(&Sampled::default());
            assert!(counts.lines().any(|line| {
                line == r#"documents_request_refusals_total{check="credential-malformed"} 1"#
            }));
            assert!(!counts.contains("malformed-token"));
            for private in ["malformed-canary", "citizen-1", "citizen-portal", &bearer] {
                assert!(!text.contains(private));
                assert!(!counts.contains(private));
            }
        }
        assert_eq!(bodies[0], bodies[1]);
    }

    #[tokio::test]
    async fn a_verified_context_stays_with_the_bearers_own_profile() {
        let bearer = token(citizen_claims());
        let (signer, verifier) = context_keys();
        let auth = authenticator().with_call_context_verifier(Some(verifier));
        let mut headers = context_headers(&signer, AUDIENCE, &bearer, None, None).await;
        headers.extend(authorization(&format!("Bearer {bearer}")));
        let Ok((caller, Some(context))) = authenticate_request(
            &auth,
            &headers,
            DocumentRoute::Read,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .await
        else {
            panic!("expected the verified caller and context");
        };
        assert_eq!(caller.profile_id.as_str(), "citizen");
        assert_eq!(caller.subject, "citizen-1");
        assert_eq!(context.person().unwrap().subject, "partner-reader");
    }

    async fn without_scope(
        auth: &DocumentsAuthenticator,
        bearer: &str,
        mut headers: HeaderMap,
        route: DocumentRoute,
    ) -> Result<Caller, (ProblemCode, FailedCheck, Option<&'static str>)> {
        headers.extend(authorization(&format!("Bearer {bearer}")));
        authenticate_request(auth, &headers, route, &BTreeMap::new(), &BTreeMap::new())
            .await
            .map(|(caller, _)| caller)
            .map_err(|refusal| {
                let ServiceError::Refused { check, .. } = refusal.error else {
                    panic!("a refusal names its check");
                };
                (refusal.error.problem(), check, refusal.remedy)
            })
    }

    #[tokio::test]
    async fn a_reader_without_a_scope_passes_the_gate_of_two_routes_only() {
        let (signer, verifier) = context_keys();
        let auth = authenticator_without_scopes().with_call_context_verifier(Some(verifier));
        let bearer = token_without_scopes();
        let headers = direct_context_headers(&signer, AUDIENCE, &bearer).await;
        for route in [DocumentRoute::Download, DocumentRoute::ReceivedGrants] {
            let caller = without_scope(&auth, &bearer, headers.clone(), route)
                .await
                .unwrap();
            assert_eq!(caller.profile_id.as_str(), "staff");
        }
        for route in [DocumentRoute::Read, DocumentRoute::Other] {
            assert_eq!(
                without_scope(&auth, &bearer, headers.clone(), route)
                    .await
                    .unwrap_err(),
                (
                    ProblemCode::ProfileNotAuthorized,
                    FailedCheck::Operation,
                    None
                ),
                "{route:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_reader_without_a_scope_needs_a_context_that_names_this_very_person() {
        let (signer, verifier) = context_keys();
        let unkeyed = authenticator_without_scopes();
        let auth = authenticator_without_scopes().with_call_context_verifier(Some(verifier));
        let bearer = token_without_scopes();
        let direct = direct_context_headers(&signer, AUDIENCE, &bearer).await;
        let as_service = context_headers(&signer, AUDIENCE, &bearer, Some("issuer"), None).await;
        let missing = FailedCheck::CredentialMissing;
        for (auth, headers, check, remedy) in [
            (&auth, HeaderMap::new(), missing, "call-context-missing"),
            (&unkeyed, direct, missing, "call-context-key-not-configured"),
            (
                &auth,
                as_service,
                FailedCheck::TokenClaims,
                "call-context-names-another-caller",
            ),
        ] {
            for route in [DocumentRoute::Download, DocumentRoute::ReceivedGrants] {
                assert_eq!(
                    without_scope(auth, &bearer, headers.clone(), route)
                        .await
                        .unwrap_err(),
                    (ProblemCode::ProfileNotAuthorized, check, Some(remedy)),
                    "{route:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_acting_for_header_opens_nothing_for_a_reader_without_a_scope() {
        let (signer, verifier) = context_keys();
        let auth = authenticator_without_scopes().with_call_context_verifier(Some(verifier));
        let bearer = token_without_scopes();
        let party = ActingForContext {
            register: "urn:example:register".to_owned(),
            party: Uuid::new_v4().to_string(),
        };
        let own = direct_context_headers(&signer, AUDIENCE, &bearer).await;
        let for_party =
            context_headers(&signer, AUDIENCE, &bearer, None, Some(party.clone())).await;
        for signed in [own, for_party.clone()] {
            for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                let mut headers = signed.clone();
                headers.insert(name, party.party.parse().unwrap());
                for route in [DocumentRoute::Download, DocumentRoute::ReceivedGrants] {
                    assert_eq!(
                        without_scope(&auth, &bearer, headers.clone(), route)
                            .await
                            .unwrap_err()
                            .0,
                        ProblemCode::ActingForUnsupported,
                        "{name} {route:?}"
                    );
                }
            }
        }
        // A signed party without its header is no personal call either.
        assert_eq!(
            without_scope(&auth, &bearer, for_party, DocumentRoute::Download)
                .await
                .unwrap_err()
                .0,
            ProblemCode::ProfileNotAuthorized
        );
    }

    #[test]
    fn a_shared_mandate_source_only_covers_policies_for_this_register_and_profile() {
        use registry_platform_yaml::UniqueList;

        let id = |name: &str| LocalId::new(name).unwrap();
        let mut policies = crate::auth::tests::project().document_policies;
        for (policy, register, profile) in [
            ("named-share", "civil", "citizen"),
            ("citizen-delivery", "other", "citizen"),
            ("institutional-custody", "civil", "reader"),
        ] {
            policies.get_mut(&id(policy)).unwrap().representation =
                Some(registry_documents_core::Representation {
                    register: id(register),
                    mandate_sources: UniqueList::new(vec![id("guardianship")]).unwrap(),
                    representative_profiles: UniqueList::new(vec![id(profile)]).unwrap(),
                });
        }
        assert_eq!(
            mandate_sources(&policies, &id("civil"), &id("citizen")),
            BTreeMap::from([(&id("guardianship"), vec![&id("named-share")])])
        );
    }

    #[tokio::test]
    async fn representative_profile_must_be_listed_for_the_selected_register() {
        use registry_platform_yaml::UniqueList;

        let bearer = token(citizen_claims());
        let (signer, verifier) = context_keys();
        let auth = authenticator().with_call_context_verifier(Some(verifier));
        let party = ActingForContext {
            register: "urn:example:register".to_owned(),
            party: Uuid::new_v4().to_string(),
        };
        let mut headers =
            context_headers(&signer, AUDIENCE, &bearer, None, Some(party.clone())).await;
        headers.insert(ACTING_FOR_HEADER, party.party.parse().unwrap());
        let (caller, context) = auth
            .authenticate_with_context(&bearer, &headers)
            .await
            .unwrap();
        let context = context.unwrap();
        let selected = LocalId::new("selected").unwrap();
        let other = LocalId::new("other").unwrap();
        let registers = BTreeMap::from([
            (other.clone(), ExternalId::new("urn:example:other").unwrap()),
            (selected.clone(), ExternalId::new(party.register).unwrap()),
        ]);
        let mut policies = crate::auth::tests::project().document_policies;
        let rule = |register: &LocalId| registry_documents_core::Representation {
            register: register.clone(),
            mandate_sources: UniqueList::new(vec![LocalId::new("source").unwrap()]).unwrap(),
            representative_profiles: UniqueList::new(vec![caller.profile_id.clone()]).unwrap(),
        };
        let policy = LocalId::new("named-share").unwrap();
        policies.get_mut(&policy).unwrap().representation = Some(rule(&other));
        let refusal = representative_register(&headers, &context, &caller, &registers, &policies)
            .unwrap_err();
        assert_eq!(refusal.error.problem(), ProblemCode::ActingForUnsupported);

        policies.get_mut(&policy).unwrap().representation = Some(rule(&selected));
        assert!(matches!(
            representative_register(&headers, &context, &caller, &registers, &policies),
            Ok(id) if id == &selected
        ));

        // Selecting a register must never release the caller's personal documents.
        headers.extend(authorization(&format!("Bearer {bearer}")));
        let refusal =
            authenticate_request(&auth, &headers, DocumentRoute::Read, &registers, &policies)
                .await
                .unwrap_err();
        assert_eq!(refusal.error.problem(), ProblemCode::ActingForUnsupported);
    }

    #[tokio::test]
    async fn a_verified_party_never_falls_back_to_personal_access() {
        let bearer = token(citizen_claims());
        let (signer, verifier) = context_keys();
        let app = authenticating_shell_with(
            authenticator().with_call_context_verifier(Some(verifier)),
            Posture::Production,
        );
        let party = ActingForContext {
            register: "urn:example:register".to_owned(),
            party: Uuid::new_v4().to_string(),
        };
        let mut headers =
            context_headers(&signer, AUDIENCE, &bearer, None, Some(party.clone())).await;
        let missing = context_request(&app, "GET", DOCUMENTS_PATH, &bearer, headers.clone()).await;
        expect_refusal(
            missing,
            ProblemCode::CallContextInvalid,
            FailedCheck::TokenClaims,
        )
        .await;
        headers.insert(ACTING_FOR_HEADER, Uuid::nil().to_string().parse().unwrap());
        let mismatch = context_request(&app, "GET", DOCUMENTS_PATH, &bearer, headers.clone()).await;
        expect_refusal(
            mismatch,
            ProblemCode::CallContextInvalid,
            FailedCheck::TokenClaims,
        )
        .await;
        headers.insert(ACTING_FOR_HEADER, party.party.parse().unwrap());
        let matched = context_request(&app, "GET", DOCUMENTS_PATH, &bearer, headers).await;
        expect_refusal(
            matched,
            ProblemCode::ActingForUnsupported,
            FailedCheck::Operation,
        )
        .await;
    }

    #[tokio::test]
    async fn admission_refusals_answer_403_while_anonymous_and_concealed_keep_their_status() {
        let app =
            authenticating_shell_with(crate::auth::tests::authenticator(), Posture::Production);

        // Identity-only token -> 403 profile.not-authorized without Bearer challenge.
        let mut identity_only = crate::auth::tests::citizen_claims();
        identity_only["scope"] = serde_json::json!("openid profile");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!("Bearer {}", crate::auth::tests::token(identity_only)),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::ProfileNotAuthorized).await;
        assert!(headers.get(WWW_AUTHENTICATE).is_none());

        // Unlisted client -> 403 profile.not-authorized without Bearer challenge.
        let mut unlisted = crate::auth::tests::citizen_claims();
        unlisted["azp"] = serde_json::json!("unlisted-client");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!("Bearer {}", crate::auth::tests::token(unlisted)),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::ProfileNotAuthorized).await;
        assert!(headers.get(WWW_AUTHENTICATE).is_none());

        // Kind conflict against declared issuer kind -> 403 profile.not-authorized.
        let declared_app = authenticating_shell_with(
            crate::auth::tests::authenticator_with(
                crate::auth::tests::verifier(),
                registry_platform_oidc::DeclaredKinds::Issuer(
                    registry_platform_oidc::ActorKind::Service,
                ),
            ),
            Posture::Production,
        );
        let response = declared_app
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            crate::auth::tests::token(crate::auth::tests::citizen_claims())
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::ProfileNotAuthorized).await;
        assert!(headers.get(WWW_AUTHENTICATE).is_none());

        // Anonymous request still answers 401 with Bearer challenge.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(response, ProblemCode::AuthenticationRefused).await;
        assert_eq!(headers.get(WWW_AUTHENTICATE).unwrap(), "Bearer");

        // Concealed resource still answers 404.
        let concealed = app
            .oneshot(
                Request::builder()
                    .uri("/v1/documents/00000000-0000-0000-0000-000000000000")
                    .header(AUTHORIZATION, format!("Bearer {}", token(citizen_claims())))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let headers = expect_problem(concealed, ProblemCode::ResourceNotFound).await;
        assert!(headers.get(WWW_AUTHENTICATE).is_none());
    }

    #[tokio::test]
    async fn authenticated_concealed_route_answers_404_and_names_visibility_only_in_development() {
        let valid_token = crate::auth::tests::token(crate::auth::tests::citizen_claims());
        for posture in [Posture::Production, Posture::Development] {
            let response = authenticating_shell_with(crate::auth::tests::authenticator(), posture)
                .oneshot(
                    Request::builder()
                        .uri("/v1/documents/00000000-0000-0000-0000-000000000000")
                        .header("authorization", format!("Bearer {valid_token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{posture:?}");
            assert!(
                response.headers().get(WWW_AUTHENTICATE).is_none(),
                "{posture:?}"
            );
            assert_eq!(
                response
                    .extensions()
                    .get::<RefusalNote>()
                    .map(|note| note.check),
                Some(FailedCheck::Visibility),
                "{posture:?}"
            );
            let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], "resource.not-found", "{posture:?}");
            if posture == Posture::Production {
                assert!(
                    body.get("failedCheck").is_none(),
                    "production concealed 404 must not expose failedCheck: {body}"
                );
            } else {
                assert_eq!(
                    body.get("failedCheck").and_then(serde_json::Value::as_str),
                    Some("visibility"),
                    "development concealed 404 must name visibility: {body}"
                );
            }
        }
    }

    #[test]
    fn config_refused_key_sources_answer_503_service_unavailable() {
        let error = authentication_refusal(AuthenticationError::Refused(
            FailedCheck::KeySourceUnavailable,
        ));
        assert_eq!(error.problem(), ProblemCode::ServiceUnavailable);
        assert_eq!(
            authentication_refusal(AuthenticationError::Unavailable).problem(),
            ProblemCode::ServiceUnavailable
        );
    }

    #[tokio::test]
    async fn a_delegated_token_is_refused() {
        use registry_documents_core::{AccessProfiles, DocumentsProject};
        use registry_platform_oidc::{DeclaredKinds, ASSERTION_ISSUER_CLAIM};

        let authority = "https://authority.example.test";
        let exchange_client = "citizen-exchange";
        let project_yaml =
            include_str!("../../../products/documents/examples/starter/documents.yaml").replace(
                "requesterClients: [citizen-portal]",
                "requesterClients: [citizen-portal, citizen-exchange]",
            );
        let project = DocumentsProject::decode("documents.yaml", project_yaml.as_bytes())
            .unwrap()
            .value;
        let verifier = crate::auth::tests::verifier()
            .with_allowed_clients(vec![
                "civil-registry-app".to_owned(),
                "citizen-portal".to_owned(),
                exchange_client.to_owned(),
            ])
            .with_assertion_issuers(std::collections::BTreeMap::from([(
                exchange_client.to_owned(),
                vec![authority.to_owned()],
            )]));
        let authenticator = DocumentsAuthenticator::new(
            vec![crate::auth::IssuerSource::new(
                "main",
                verifier,
                crate::auth::tests::keys(),
                DeclaredKinds::None,
            )],
            AccessProfiles::new(&project),
        )
        .unwrap();
        let app = authenticating_shell_with(authenticator, Posture::Development);

        let mut direct_exchange = crate::auth::tests::citizen_claims();
        direct_exchange["azp"] = serde_json::json!(exchange_client);
        direct_exchange[ASSERTION_ISSUER_CLAIM] = serde_json::json!(authority);
        let admitted = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            crate::auth::tests::token(direct_exchange.clone())
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            admitted.status(),
            StatusCode::OK,
            "the exchange client and profile admit a direct exchanged token without act"
        );

        let mut delegated = direct_exchange.clone();
        delegated["act"] = serde_json::json!({"sub": "assistant-actor"});
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!("Bearer {}", crate::auth::tests::token(delegated)),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], ProblemCode::AuthenticationRefused.code());
        assert_eq!(
            body.get("failedCheck").and_then(serde_json::Value::as_str),
            Some(FailedCheck::Delegation.as_str()),
            "a delegated token must fail the delegation check: {body}"
        );

        let mut may_act = direct_exchange;
        may_act["may_act"] = serde_json::json!({"sub": "assistant-actor"});
        let response = app
            .oneshot(
                Request::builder()
                    .uri(DOCUMENTS_PATH)
                    .header(
                        "authorization",
                        format!("Bearer {}", crate::auth::tests::token(may_act)),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
    }

    #[test]
    fn every_failed_check_maps_through_refusal_class() {
        for check in FailedCheck::ALL {
            let error = refusal_error_for_check(check);
            let problem = error.problem();
            let expected = match check.class() {
                RefusalClass::Credential => ProblemCode::AuthenticationRefused,
                RefusalClass::Admission => ProblemCode::ProfileNotAuthorized,
                RefusalClass::Unavailable => ProblemCode::ServiceUnavailable,
            };
            assert_eq!(problem, expected, "{check:?}");
        }
    }
}

#[cfg(test)]
mod token_characterisation;
