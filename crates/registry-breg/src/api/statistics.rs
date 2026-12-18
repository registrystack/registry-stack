// SPDX-License-Identifier: Apache-2.0
//! Governed, disclosure-controlled count datasets over the ordinary read policy.

use super::*;
use crate::audit::{
    begin_statistics_pre_io_audit, record_http_refusal_audit, statistics_terminal_entry,
    HttpRefusalAudit, PreIoAudit, PreIoAuditKind, ReadTerminalAudit, RefusalHttpMethod,
    StatisticsTerminalAudit, TerminalAudit, TerminalAuditOutcome,
};
use crate::correlation::{statistics_problem, RequestDeadline};
use crate::cursor::{
    CursorBinding, CursorContinuation, CursorError, CursorQuery, CursorQueryScope,
};
use crate::model::{CompiledStatisticalDataset, HttpMethod};
use crate::postgres::{
    StatisticsDryRunRequest, StatisticsExactRequest, StatisticsLiveRequest,
    StatisticsPublishRequest, StatisticsReleaseListCursor, StatisticsReleaseListRequest,
    StatisticsReleaseRefusal, StatisticsReleaseSelection, StatisticsSeriesRequest,
    StatisticsServiceError, StatisticsVersionReadRequest, StatisticsWithdrawalRequest,
};
use crate::problem::ProblemCode;
use crate::statistics::{
    canonical_document, document_csv, ReleaseStatus, StatisticsDocument, WithdrawalReason,
};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::time::Duration;

// Keep database work inside the outer HTTP budget while leaving time to
// construct and enqueue its terminal audit response.
const STATISTICS_TERMINAL_AUDIT_RESERVE: Duration = Duration::from_millis(500);

fn statistics_work_deadline(
    now: tokio::time::Instant,
    outer: tokio::time::Instant,
) -> tokio::time::Instant {
    outer
        .checked_sub(STATISTICS_TERMINAL_AUDIT_RESERVE)
        .unwrap_or(now)
        .max(now)
        .min(outer)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Live,
    Exact,
    List,
    Series,
    Latest,
    Version,
    Publish,
    DryRun,
    Withdraw,
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Live => "read-live",
            Self::Exact => "read-exact",
            Self::List => "list-releases",
            Self::Series => "read-released-series",
            Self::Latest => "read-latest-release",
            Self::Version => "read-release-version",
            Self::Publish => "publish-release",
            Self::DryRun => "dry-run-release",
            Self::Withdraw => "withdraw-release",
        }
    }
    fn method(self) -> HttpMethod {
        if matches!(self, Self::Publish | Self::DryRun | Self::Withdraw) {
            HttpMethod::Post
        } else {
            HttpMethod::Get
        }
    }
}
#[derive(Clone)]
struct Route {
    dataset: String,
    kind: Kind,
}
impl Route {
    fn id(&self) -> String {
        format!("statistics.{}.{}", self.dataset, self.kind.name())
    }
}

pub(super) fn routes(service: &HttpService) -> Router<Arc<HttpService>> {
    let mut app = Router::new();
    for dataset in service.registry.statistical_datasets().values() {
        let root = format!("/v1/statistics/{}", dataset.id);
        if !dataset.live_profiles.is_empty() {
            app = app.route(
                &format!("{root}:live"),
                get(dispatch).layer(Extension(Route {
                    dataset: dataset.id.clone(),
                    kind: Kind::Live,
                })),
            );
        }
        if dataset.exact_reads.is_some() {
            app = app.route(
                &format!("{root}:exact"),
                get(dispatch).layer(Extension(Route {
                    dataset: dataset.id.clone(),
                    kind: Kind::Exact,
                })),
            );
        }
        if dataset.releases.is_some() {
            for (suffix, kind) in [
                ("/releases", Kind::List),
                ("/releases:series", Kind::Series),
                ("/releases/{period}", Kind::Latest),
                ("/releases/{period}/versions/{version}", Kind::Version),
                ("/releases/{period}/versions", Kind::Publish),
                ("/releases/{period}/versions:dry-run", Kind::DryRun),
                (
                    "/releases/{period}/versions/{version}/withdrawal",
                    Kind::Withdraw,
                ),
            ] {
                let method = if kind.method() == HttpMethod::Post {
                    post(dispatch)
                } else {
                    get(dispatch)
                };
                app = app.route(
                    &format!("{root}{suffix}"),
                    method.layer(Extension(Route {
                        dataset: dataset.id.clone(),
                        kind,
                    })),
                );
            }
        }
    }
    app
}

/// Authorize one explicit profile or select by fit, preserving ordinary list context for source reads.
fn authorize(
    service: &HttpService,
    dataset: &CompiledStatisticalDataset,
    kind: Kind,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
) -> Option<AuthorizedRequestContext> {
    authorize_with_mode(service, dataset, kind, claims, selected, true).ok()
}

pub(super) fn authorize_with_reason(
    service: &HttpService,
    dataset: &CompiledStatisticalDataset,
    kind: Kind,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
) -> Result<AuthorizedRequestContext, RouteAdmissionError> {
    authorize_with_mode(service, dataset, kind, claims, selected, false)
}

fn authorize_with_mode(
    service: &HttpService,
    dataset: &CompiledStatisticalDataset,
    kind: Kind,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    discovery: bool,
) -> Result<AuthorizedRequestContext, RouteAdmissionError> {
    let eligible = |id: &str| {
        claims.reaches_profile(id)
            && match kind {
                Kind::Live => dataset.live_profiles.contains(id),
                Kind::Exact => dataset
                    .exact_reads
                    .as_ref()
                    .is_some_and(|exact| exact.readers.contains(id)),
                Kind::Publish | Kind::DryRun | Kind::Withdraw => {
                    dataset.releases.as_ref().is_some_and(|r| r.publisher == id)
                }
                _ => dataset.releases.as_ref().is_some_and(|r| {
                    r.publisher == id
                        || r.readers.contains(id)
                        || dataset.live_profiles.contains(id)
                }),
            }
    };
    let configured_default = dataset
        .access_profiles
        .iter()
        .find(|(id, profile)| eligible(id) && profile.default)
        .map(|(id, _)| id.as_str());
    let candidates = dataset
        .access_profiles
        .keys()
        .filter(|id| eligible(id))
        .map(String::as_str)
        .collect::<Vec<_>>();
    let default_id = configured_default.or_else(|| (candidates.len() == 1).then(|| candidates[0]));

    let authorize_one = |selected_id: &str| -> Result<AuthorizedRequestContext, RouteRefusal> {
        if !eligible(selected_id) {
            return Err(RouteRefusal::surface(FailedCheck::AccessProfile));
        }
        claims
            .principal()
            .ok_or(RouteRefusal::admission_check(FailedCheck::TokenClaims))?;
        if matches!(
            kind,
            Kind::Live | Kind::Publish | Kind::DryRun | Kind::Withdraw
        ) {
            let route = service
                .registry
                .routes()
                .routes
                .iter()
                .find(|route| {
                    route.entity_id == dataset.unit_entity_id
                        && route.operation == Operation::List
                        && read_path_for_route(service, route).is_none()
                })
                .ok_or(RouteRefusal::surface(FailedCheck::AccessProfile))?;
            let mut options = QueryOptions::default();
            options.parsed.access_profile = Some(selected_id.to_owned());
            return match authorize_route_with_reason(service, route, claims, &options) {
                Ok(surface) => Ok(surface.context),
                Err(RouteAdmissionError::Refused(refusal)) => Err(refusal),
                Err(RouteAdmissionError::Ambiguous(_)) => {
                    Err(RouteRefusal::surface(FailedCheck::AccessProfile))
                }
            };
        }
        let profile = dataset
            .access_profiles
            .get(selected_id)
            .ok_or(RouteRefusal::surface(FailedCheck::AccessProfile))?;
        let boundaries =
            authorize_profile_claims(profile, claims).map_err(RouteRefusal::admission)?;
        Ok(AuthorizedRequestContext::new(
            claims.principal().map(str::to_owned),
            claims.purpose().map(str::to_owned),
            selected_id.to_owned(),
            boundaries,
        )
        .with_task_grant(task_grant_binding(profile, claims).map_err(RouteRefusal::admission)?)
        .with_audit_context(claims)
        .with_recipients(claims))
    };

    if let Some(selected_id) = selected {
        return authorize_one(selected_id).map_err(RouteAdmissionError::Refused);
    }
    let mut admitted = Vec::new();
    let mut default_refusal = None;
    let mut first_refusal = None;
    for &candidate in &candidates {
        match authorize_one(candidate) {
            Ok(context) => admitted.push(context),
            Err(refusal) => {
                if default_id == Some(candidate) {
                    default_refusal = Some((candidate, refusal));
                }
                if first_refusal.is_none() {
                    first_refusal = Some((candidate, refusal));
                }
            }
        }
    }
    if admitted.is_empty() {
        let (chosen_id, refusal) = default_refusal
            .or(first_refusal)
            .map(|(id, r)| (Some(id), r))
            .unwrap_or((None, RouteRefusal::surface(FailedCheck::AccessProfile)));
        if refusal.check == FailedCheck::Scope {
            if let Some(profile) = chosen_id.and_then(|id| dataset.access_profiles.get(id)) {
                claims.declare_scope_refusal(&profile.required_scopes, Some(&profile.id));
            }
        } else {
            claims.clear_declared_scope();
        }
        return Err(RouteAdmissionError::Refused(refusal));
    }
    claims.clear_declared_scope();
    if admitted.len() == 1 {
        return Ok(admitted.remove(0));
    }
    if let Some(default_id) = default_id {
        if let Some(position) = admitted
            .iter()
            .position(|context| context.selected_profile() == default_id)
        {
            return Ok(admitted.remove(position));
        }
    }
    if discovery {
        return Ok(admitted.remove(0));
    }
    let ids = admitted
        .into_iter()
        .map(|context| context.selected_profile().to_owned())
        .collect();
    Err(RouteAdmissionError::Ambiguous(ids))
}

#[derive(Default)]
struct Options {
    values: BTreeMap<String, String>,
}
impl Options {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn parse(raw: Option<&str>, kind: Kind) -> Result<Self, &'static str> {
        let mut result = Self::default();
        let Some(raw) = raw else { return Ok(result) };
        if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
            return Err("query");
        }
        for pair in raw.split('&') {
            let (name, value) = pair.split_once('=').ok_or("query")?;
            let name = percent_decode(name).map_err(|_| "query")?;
            let value = percent_decode(value).map_err(|_| "query")?;
            let key = match name.as_str() {
                "accessProfile" => "accessProfile",
                "from" => "from",
                "to" => "to",
                "status" => "status",
                "limit" => "limit",
                "cursor" => "cursor",
                _ => return Err("query"),
            };
            let allowed = key == "accessProfile"
                || match kind {
                    Kind::Live | Kind::Exact => matches!(key, "from" | "to"),
                    Kind::Series => matches!(key, "from" | "to" | "status"),
                    Kind::List => matches!(key, "limit" | "cursor"),
                    Kind::Latest => key == "status",
                    _ => false,
                };
            if !allowed || value.is_empty() || result.values.insert(name, value).is_some() {
                return Err(key);
            }
        }
        Ok(result)
    }
    fn selection(&self) -> Result<StatisticsReleaseSelection, &'static str> {
        match self.get("status") {
            None => Ok(StatisticsReleaseSelection::Any),
            Some("final") => Ok(StatisticsReleaseSelection::Final),
            _ => Err("status"),
        }
    }
    fn limit(&self) -> Result<u16, &'static str> {
        let Some(raw) = self.get("limit") else {
            return Ok(50);
        };
        let n = raw.parse::<u16>().map_err(|_| "limit")?;
        if !(1..=100).contains(&n) || n.to_string() != raw {
            return Err("limit");
        };
        Ok(n)
    }
}

async fn refusal(
    service: &HttpService,
    route: &Route,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    correlation: &RequestCorrelation,
    response: Response,
) -> Response {
    refusal_with_reason(
        service,
        route,
        claims,
        selected,
        correlation,
        response,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn refusal_with_acting_for(
    service: &HttpService,
    route: &Route,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    acting_for: Option<Uuid>,
    correlation: &RequestCorrelation,
    response: Response,
    reason: Option<ReadRefusalReason>,
) -> Response {
    let selected = selected.filter(|id| {
        service
            .registry
            .statistical_datasets()
            .get(&route.dataset)
            .is_some_and(|d| d.access_profiles.contains_key(*id))
    });
    let Some(backend) = &service.statistics else {
        return match service
            .records
            .refusal(RecordReadRefusal {
                refusal_reason: reason,
                method: route.kind.method(),
                operation_id: route.id(),
                target_record: None,
                principal: claims.principal().map(str::to_owned),
                caller_issuer: claims.caller_issuer().map(str::to_owned),
                audit_context: crate::audit::RequestAuditContext::from_claims(claims),
                selected_access_profile: selected.map(str::to_owned),
                purpose_present: claims.purpose().is_some(),
                acting_for,
                party_basis: claims.party_basis(acting_for),
                correlation: correlation.clone(),
            })
            .await
        {
            Ok(()) => response,
            Err(_) => unavailable(),
        };
    };
    if record_http_refusal_audit(
        backend.audit(),
        backend.expected(),
        HttpRefusalAudit {
            refusal_reason: reason,
            context: crate::audit::RequestAuditContext::from_claims(claims),
            method: route.kind.method().into(),
            operation_id: &route.id(),
            target_record: None,
            action_id: None,
            principal: claims.principal(),
            caller_issuer: claims.caller_issuer(),
            selected_access_profile: selected,
            purpose_present: claims.purpose().is_some(),
            acting_for,
            correlation,
        },
    )
    .await
    .is_err()
    {
        return unavailable();
    }
    response
}

async fn refusal_with_reason(
    service: &HttpService,
    route: &Route,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    correlation: &RequestCorrelation,
    response: Response,
    reason: Option<ReadRefusalReason>,
) -> Response {
    refusal_with_acting_for(
        service,
        route,
        claims,
        selected,
        None,
        correlation,
        response,
        reason,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // The bounded refusal audit carries the exact HTTP identity.
async fn refusal_for_operation(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    correlation: &RequestCorrelation,
    response: Response,
    method: RefusalHttpMethod,
    operation_id: &str,
    reason: Option<ReadRefusalReason>,
) -> Response {
    let Some(backend) = &service.statistics else {
        return unavailable();
    };
    if record_http_refusal_audit(
        backend.audit(),
        backend.expected(),
        HttpRefusalAudit {
            refusal_reason: reason,
            context: crate::audit::RequestAuditContext::from_claims(claims),
            method,
            operation_id,
            target_record: None,
            action_id: None,
            principal: claims.principal(),
            caller_issuer: claims.caller_issuer(),
            selected_access_profile: selected,
            purpose_present: claims.purpose().is_some(),
            acting_for: None,
            correlation,
        },
    )
    .await
    .is_err()
    {
        return unavailable();
    }
    response
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<Route>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    deadline: Option<Extension<RequestDeadline>>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    Path(path): Path<HashMap<String, String>>,
    body: Body,
) -> Response {
    let Some(dataset) = service.registry.statistical_datasets().get(&route.dataset) else {
        // Unknown IDs are caller input, so refusal auditing uses the fixed route kind.
        return refusal(
            &service,
            &Route {
                dataset: String::new(),
                kind: route.kind,
            },
            &claims,
            None,
            &correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    };
    let selected = admission_profile(raw.as_deref());
    let context =
        match authorize_with_reason(&service, dataset, route.kind, &claims, selected.as_deref()) {
            Ok(context) => context,
            Err(RouteAdmissionError::Ambiguous(profiles)) => {
                return crate::correlation::ambiguous_access_profile_response(profiles);
            }
            Err(RouteAdmissionError::Refused(refusal)) => {
                let reason = (route.kind.method() == HttpMethod::Get
                    && refusal.reason == ReadRefusalReason::ProfileAdmission)
                    .then_some(refusal.reason);
                return refusal_with_reason(
                    &service,
                    &route,
                    &claims,
                    selected.as_deref(),
                    &correlation,
                    profile_not_authorized(refusal.check),
                    reason,
                )
                .await;
            }
        };
    super::acting_for::mark_acting_for_handled();
    match crate::acting_for::parse_acting_for_header(&headers) {
        Ok(None) => {}
        Ok(Some(party)) => {
            return refusal_with_acting_for(
                &service,
                &route,
                &claims,
                Some(context.selected_profile()),
                Some(party),
                &correlation,
                super::acting_for::acting_for_not_applicable(),
                None,
            )
            .await;
        }
        Err(crate::acting_for::ActingForHeaderError::Invalid) => {
            return refusal_with_acting_for(
                &service,
                &route,
                &claims,
                Some(context.selected_profile()),
                None,
                &correlation,
                super::acting_for::acting_for_invalid(),
                None,
            )
            .await;
        }
    }
    let options = match Options::parse(raw.as_deref(), route.kind) {
        Ok(v) => v,
        Err(field) => {
            return refusal(
                &service,
                &route,
                &claims,
                Some(context.selected_profile()),
                &correlation,
                statistics_invalid_query_at(field),
            )
            .await;
        }
    };
    let Some(backend) = &service.statistics else {
        return unavailable();
    };
    let attempt = begin_statistics_pre_io_audit(
        backend.audit(),
        backend.expected(),
        &context,
        PreIoAudit {
            kind: PreIoAuditKind::Attempt,
            method: route.kind.method(),
            operation_id: &route.id(),
            target_record: None,
            refusal_reason: None,
            correlation: &correlation,
        },
    )
    .await;
    let Ok(_attempt) = attempt else {
        return unavailable();
    };
    let now = chrono::Utc::now();
    let deadline = statistics_work_deadline(
        tokio::time::Instant::now(),
        deadline
            .map(|Extension(d)| d.0)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(10))
            .min(tokio::time::Instant::now() + Duration::from_secs(30)),
    );
    let period = path.get("period").map(String::as_str);
    let version = path
        .get("version")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|v| *v > 0 && path.get("version") == Some(&v.to_string()));
    let mut lifecycle = None;
    let mut commit_unresolved = false;
    let result = if deadline <= tokio::time::Instant::now() {
        Err(service_problem(StatisticsServiceError::Timeout))
    } else {
        execute(
            &service,
            &route,
            &context,
            &options,
            period,
            version,
            &headers,
            body,
            deadline,
            now,
            &mut lifecycle,
            &mut commit_unresolved,
        )
        .await
    };
    let (response, count) = match result {
        Ok(v) => v,
        Err(response) => (response, 0),
    };
    // An unresolved commit proves neither a commit nor a refusal, so no
    // terminal entry is appended: the attempt's drop answers it `unfinished`.
    if commit_unresolved {
        return response;
    }
    let success = response.status().is_success();
    let hasher = backend.audit().profile().key_hasher();
    let principal = context
        .principal()
        .map(|p| {
            crate::audit::principal_pseudonym(
                &hasher,
                &backend.expected().activation_id,
                p,
                context.caller_issuer(),
            )
        })
        .transpose();
    let Ok(principal) = principal else {
        return unavailable();
    };
    let query_reference = service
        .cursors
        .binding_digest(
            b"breg-statistical-query-v1",
            &json!({
                "from": options.get("from"),
                "to": options.get("to"),
                "status": options.get("status"),
            }),
        )
        .ok();
    let row_boundary_reference = service
        .cursors
        .binding_digest(b"breg-statistical-boundary-v1", &boundary_value(&context))
        .ok();
    let entry = statistics_terminal_entry(
        backend.audit().profile(),
        StatisticsTerminalAudit {
            read: ReadTerminalAudit {
                terminal: TerminalAudit {
                    context: context.audit_context().cloned(),
                    outcome: if success {
                        if route.kind.method() == HttpMethod::Post && route.kind != Kind::DryRun {
                            if lifecycle.as_ref().is_some_and(|l: &Lifecycle| l.replayed) {
                                TerminalAuditOutcome::Replayed
                            } else {
                                TerminalAuditOutcome::Committed
                            }
                        } else {
                            TerminalAuditOutcome::Returned
                        }
                    } else {
                        TerminalAuditOutcome::Refused
                    },
                    method: route.kind.method(),
                    operation_id: route.id(),
                    entity_id: None,
                    action_id: None,
                    package_revision: backend.expected().activation_id.clone(),
                    selected_access_profile: context.selected_profile().to_owned(),
                    purpose_present: context.purpose().is_some(),
                    principal_reference: principal,
                    record_reference: None,
                    record_revision: None,
                    result_count: Some(count),
                    field_set_reference: None,
                    acting_for: None,
                    memberships: Vec::new(),
                    correlation: correlation.clone(),
                },
                query_reference,
                row_boundary_reference,
            },
            dataset_id: &route.dataset,
            period_code: period,
            period_range: match route.kind {
                Kind::Exact => options.get("from").zip(options.get("to")),
                Kind::DryRun => period.zip(period),
                _ => None,
            }
            .filter(|(from, to)| [from, to].into_iter().all(|code| audit_period_code(code))),
            version: lifecycle
                .as_ref()
                .map(|l| l.header.version as i64)
                .or(version),
            status: lifecycle.as_ref().map(|l| match l.header.status {
                ReleaseStatus::Provisional => "provisional",
                ReleaseStatus::Final => "final",
            }),
            content_digest: lifecycle
                .as_ref()
                .and_then(|l| l.header.content_digest.as_deref()),
        },
    );
    let Ok(entry) = entry else {
        return unavailable();
    };
    if backend.audit().append(entry).await.is_err() {
        return unavailable();
    };
    response
}

/// A requested period code short enough and plain enough to record in clear.
fn audit_period_code(code: &str) -> bool {
    code.len() <= 16
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

struct Lifecycle {
    header: crate::statistics::ReleaseVersionHeader,
    replayed: bool,
}
type HttpResult = Result<(Response, usize), Response>;
#[allow(clippy::too_many_arguments, clippy::result_large_err)] // HTTP errors carry their complete response.
async fn execute(
    service: &HttpService,
    route: &Route,
    context: &AuthorizedRequestContext,
    options: &Options,
    period: Option<&str>,
    version: Option<i64>,
    headers: &HeaderMap,
    body: Body,
    deadline: tokio::time::Instant,
    now: chrono::DateTime<chrono::Utc>,
    lifecycle: &mut Option<Lifecycle>,
    commit_unresolved: &mut bool,
) -> HttpResult {
    let backend = service.statistics.as_ref().ok_or_else(unavailable)?;
    let today = statistics_today(&service.registry, now)?;
    let selection = options.selection().map_err(statistics_invalid_query_at)?;
    let csv = !matches!(
        route.kind,
        Kind::List | Kind::Publish | Kind::DryRun | Kind::Withdraw
    ) && negotiate(headers);
    let result = match route.kind {
        Kind::Live => backend
            .live(StatisticsLiveRequest {
                context,
                dataset_id: &route.dataset,
                from: options.get("from"),
                to: options.get("to"),
                today,
                deadline,
            })
            .await
            .map_err(service_problem)
            .and_then(|d| document_response(&d, csv)),
        Kind::Exact => {
            let from = options
                .get("from")
                .ok_or_else(|| statistics_invalid_query_at("from"))?;
            let to = options
                .get("to")
                .ok_or_else(|| statistics_invalid_query_at("to"))?;
            backend
                .exact(StatisticsExactRequest {
                    context,
                    dataset_id: &route.dataset,
                    from,
                    to,
                    today,
                    deadline,
                })
                .await
                .map_err(service_problem)
                .and_then(|d| document_response(&d, csv))
        }
        Kind::Series => {
            let from = options
                .get("from")
                .ok_or_else(|| statistics_invalid_query_at("from"))?;
            let to = options
                .get("to")
                .ok_or_else(|| statistics_invalid_query_at("to"))?;
            backend
                .read_series(StatisticsSeriesRequest {
                    context,
                    dataset_id: &route.dataset,
                    from,
                    to,
                    selection,
                    today,
                    deadline,
                })
                .await
                .map_err(service_problem)
                .and_then(|d| document_response(&d, csv))
        }
        Kind::Latest | Kind::Version => {
            if route.kind == Kind::Version && version.is_none() {
                return Err(concealed(FailedCheck::Visibility));
            }
            let stored = backend
                .read_version(StatisticsVersionReadRequest {
                    context,
                    dataset_id: &route.dataset,
                    period_code: period.ok_or_else(|| concealed(FailedCheck::Visibility))?,
                    version,
                    selection,
                    deadline,
                })
                .await
                .map_err(service_problem)?;
            *lifecycle = Some(Lifecycle {
                header: stored.header.clone(),
                replayed: false,
            });
            let d: StatisticsDocument =
                serde_json::from_slice(&stored.bytes).map_err(|_| unavailable())?;
            if csv {
                document_response(&d, true)
            } else {
                Ok((
                    bytes_response(stored.bytes, "application/json", true),
                    d.cells.len(),
                ))
            }
        }
        Kind::List => {
            let limit = options.limit().map_err(statistics_invalid_query_at)?;
            let binding =
                listing_binding(service, route, context, limit).map_err(|_| unavailable())?;
            let after =
                if let Some(token) = options.get("cursor") {
                    let continuation = service
                        .cursors
                        .open_after_authorization(token, now.timestamp() as u64, |_| {
                            Ok(binding.clone())
                        })
                        .map_err(|_| statistics_problem(ProblemCode::QueryCursorInvalid, None))?
                        .continuation;
                    Some(StatisticsReleaseListCursor {
                        period: continuation.sort_value.ok_or_else(|| {
                            statistics_problem(ProblemCode::QueryCursorInvalid, None)
                        })?,
                        version: continuation.last_record_id.parse::<u64>().map_err(|_| {
                            statistics_problem(ProblemCode::QueryCursorInvalid, None)
                        })?,
                    })
                } else {
                    None
                };
            let page = backend
                .list_releases(StatisticsReleaseListRequest {
                    context,
                    dataset_id: &route.dataset,
                    after,
                    limit,
                    deadline,
                })
                .await
                .map_err(service_problem)?;
            let token = if let Some(next) = &page.next {
                let query = CursorQuery {
                    projection: Vec::new(),
                    filter: None,
                    spatial: None,
                    order: None,
                    include_count: false,
                    page_size: limit,
                    temporal_instant: None,
                    scope: CursorQueryScope::Collection {},
                };
                let continuation = CursorContinuation {
                    last_record_id: next.version.to_string(),
                    sort_value: Some(next.period.clone()),
                };
                let p = service
                    .cursors
                    .new_payload(now.timestamp() as u64, binding, query, continuation)
                    .map_err(|_| unavailable())?;
                Some(service.cursors.encode(&p).map_err(|_| unavailable())?)
            } else {
                None
            };
            let n = 0; // Release headers disclose no statistical cells.
            let bytes=serde_json::to_vec(&json!({"items":page.items,"pageInfo":{"hasMore":page.has_more,"nextCursor":token}}))
                .map_err(|_|unavailable())?;
            Ok((bytes_response(bytes, "application/json", false), n))
        }
        Kind::DryRun => {
            // A dry run stores nothing, so it reads no Idempotency-Key.
            if !single_content_type(headers, "application/json") {
                return Err(unsupported_media_type());
            }
            let value = read_json_body(body).await?;
            let status = parse_release_status(&value).map_err(body_refusal)?;
            let outcome = backend
                .dry_run(StatisticsDryRunRequest {
                    context,
                    dataset_id: &route.dataset,
                    period_code: period.ok_or_else(|| concealed(FailedCheck::Visibility))?,
                    status,
                    computed_at: now,
                    today,
                    deadline,
                })
                .await
                .map_err(service_problem)?;
            let body = registry_platform_canonical_json::canonicalize_json(&json!({
                "document": outcome.document,
                "suppressions": outcome.suppressions,
            }))
            .map_err(|_| unavailable())?;
            Ok((
                bytes_response(body, "application/json", true),
                outcome.result_count,
            ))
        }
        Kind::Publish | Kind::Withdraw => {
            let key = single_header(headers, IDEMPOTENCY_KEY_HEADER)
                .filter(|k| valid_idempotency_key(k))
                .ok_or_else(invalid_idempotency_key)?;
            if !single_content_type(headers, "application/json") {
                return Err(unsupported_media_type());
            }
            let value = read_json_body(body).await?;
            let canonical = registry_platform_canonical_json::canonicalize_json(&value)
                .map_err(|_| invalid_request())?;
            let digest: [u8; 32] = Sha256::digest(canonical).into();
            let held = if route.kind == Kind::Publish {
                let status = parse_release_status(&value).map_err(body_refusal)?;
                let period = period.ok_or_else(|| concealed(FailedCheck::Visibility))?;
                backend
                    .publish(StatisticsPublishRequest {
                        context,
                        dataset_id: &route.dataset,
                        period_code: period,
                        status,
                        idempotency_key: key,
                        route_id: &route.id(),
                        canonical_request_digest: digest,
                        computed_at: now,
                        today,
                        deadline,
                    })
                    .await
            } else {
                let reason = parse_withdrawal_reason(&value).map_err(body_refusal)?;
                let period = period.ok_or_else(|| concealed(FailedCheck::Visibility))?;
                backend
                    .withdraw(StatisticsWithdrawalRequest {
                        context,
                        dataset_id: &route.dataset,
                        period_code: period,
                        version: version.ok_or_else(|| concealed(FailedCheck::Visibility))?,
                        reason,
                        idempotency_key: key,
                        route_id: &route.id(),
                        canonical_request_digest: digest,
                        deadline,
                    })
                    .await
            }
            .map_err(|error| {
                *commit_unresolved = matches!(error, StatisticsServiceError::CommitUnresolved);
                service_problem(error)
            })?;
            let count = held.result_count;
            *lifecycle = Some(Lifecycle {
                header: held.header,
                replayed: held.replayed,
            });
            Ok((exact_mutation(&held.response, None, "", None), count))
        }
    };
    result
}

#[allow(clippy::result_large_err)] // HTTP errors carry their complete response.
async fn read_json_body(body: Body) -> Result<Value, Response> {
    let bytes = to_bytes(body, 4096).await.map_err(|_| invalid_request())?;
    parse_json_strict(&bytes).map_err(|_| invalid_request())
}

/// Parse a single-member statistical command object, naming `location` when
/// `member` is absent or invalid. Non-object roots and unknown top-level
/// members stay unlocated.
fn parse_single_member<T>(
    value: &Value,
    member: &str,
    location: RequestLocation,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, Option<RequestLocation>> {
    let object = value.as_object().ok_or(None)?;
    if object.keys().any(|key| key.as_str() != member) {
        return Err(None);
    }
    object
        .get(member)
        .and_then(Value::as_str)
        .and_then(parse)
        .ok_or(Some(location))
}

fn parse_release_status(value: &Value) -> Result<ReleaseStatus, Option<RequestLocation>> {
    parse_single_member(
        value,
        "status",
        RequestLocation::statistics_release_status(),
        |status| match status {
            "provisional" => Some(ReleaseStatus::Provisional),
            "final" => Some(ReleaseStatus::Final),
            _ => None,
        },
    )
}

fn parse_withdrawal_reason(value: &Value) -> Result<WithdrawalReason, Option<RequestLocation>> {
    parse_single_member(
        value,
        "reason",
        RequestLocation::statistics_withdrawal_reason(),
        |reason| match reason {
            "computation-error" => Some(WithdrawalReason::ComputationError),
            "source-data-error" => Some(WithdrawalReason::SourceDataError),
            "disclosure-risk" => Some(WithdrawalReason::DisclosureRisk),
            _ => None,
        },
    )
}

#[allow(clippy::result_large_err)] // HTTP errors carry their complete response.
fn document_response(document: &StatisticsDocument, csv: bool) -> HttpResult {
    let canonical = canonical_document(document).map_err(|_| unavailable())?;
    if canonical.len() > crate::compiler::MAX_STATISTICAL_RELEASE_DOCUMENT_BYTES {
        return Err(invalid_query());
    }
    let bytes = if csv {
        document_csv(document).map_err(|_| unavailable())?
    } else {
        canonical
    };
    if bytes.len() > crate::compiler::MAX_STATISTICAL_RELEASE_DOCUMENT_BYTES {
        return Err(invalid_query());
    }
    Ok((
        bytes_response(
            bytes,
            if csv {
                "text/csv; charset=utf-8"
            } else {
                "application/json"
            },
            true,
        ),
        document.cells.len(),
    ))
}
fn bytes_response(bytes: Vec<u8>, media: &'static str, digest: bool) -> Response {
    let mut builder = Response::builder()
        .status(200)
        .header(CONTENT_TYPE, media)
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization, accept");
    if digest {
        builder = builder.header(
            "repr-digest",
            format!(
                "sha-256=:{}:",
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes))
            ),
        );
    }
    builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| unavailable())
}
fn negotiate(headers: &HeaderMap) -> bool {
    let mut json_quality = (0_u16, 0_u8);
    let mut csv_quality = (0_u16, 0_u8);
    for value in headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for item in value.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or_default().trim();
            let quality = accept_quality(parts);
            if media.eq_ignore_ascii_case("text/csv") {
                csv_quality = csv_quality.max((quality, 3));
            } else if media.eq_ignore_ascii_case("application/json") {
                json_quality = json_quality.max((quality, 3));
            } else if media == "*/*" || media.eq_ignore_ascii_case("application/*") {
                json_quality = json_quality.max((quality, 1));
            }
        }
    }
    csv_quality.0 > 0 && csv_quality > json_quality
}
fn service_problem(error: StatisticsServiceError) -> Response {
    match error {
        StatisticsServiceError::Concealed => concealed(FailedCheck::Visibility),
        StatisticsServiceError::QueryInvalid { field_path } => {
            statistics_invalid_query_at(field_path)
        }
        StatisticsServiceError::ReleaseRefused(reason) => statistics_problem(
            ProblemCode::StatisticalDatasetReleaseRefused,
            Some((
                "refusalCode",
                match reason {
                    StatisticsReleaseRefusal::NegativeValue => "negative-value",
                    StatisticsReleaseRefusal::PeriodNotEnded => "period-not-ended",
                    StatisticsReleaseRefusal::BeforeFirstPeriod => "before-first-period",
                    StatisticsReleaseRefusal::ProvisionalAfterFinal => "provisional-after-final",
                    StatisticsReleaseRefusal::AlreadyWithdrawn => "already-withdrawn",
                },
            )),
        ),
        StatisticsServiceError::VersionConflict => {
            statistics_problem(ProblemCode::StatisticalDatasetVersionConflict, None)
        }
        StatisticsServiceError::VersionWithdrawn { reason_code } => statistics_problem(
            ProblemCode::StatisticalDatasetVersionWithdrawn,
            Some((
                "reasonCode",
                match reason_code.as_str() {
                    "computation-error" => "computation-error",
                    "source-data-error" => "source-data-error",
                    "disclosure-risk" => "disclosure-risk",
                    _ => return unavailable(),
                },
            )),
        ),
        StatisticsServiceError::DomainViolation {
            dataset_id,
            dimension,
        } => {
            let code = ProblemCode::StatisticalDatasetDomainViolation;
            crate::correlation::problem_response_with_field_path(
                StatusCode::from_u16(code.status()).expect("catalogue status"),
                code.title(),
                code.description(),
                code.code(),
                format!("statisticalDatasets[id={dataset_id}].dimensions[id={dimension}]"),
            )
        }
        StatisticsServiceError::Timeout => statistics_problem(ProblemCode::RequestTimeout, None),
        StatisticsServiceError::IdempotencyConflict => {
            statistics_problem(ProblemCode::IdempotencyConflict, None)
        }
        StatisticsServiceError::IdempotencyExpired => {
            statistics_problem(ProblemCode::IdempotencyExpired, None)
        }
        StatisticsServiceError::Unavailable | StatisticsServiceError::CommitUnresolved => {
            unavailable()
        }
    }
}

fn listing_binding(
    service: &HttpService,
    route: &Route,
    context: &AuthorizedRequestContext,
    limit: u16,
) -> Result<CursorBinding, CursorError> {
    let digest = |domain, value: &Value| service.cursors.binding_digest(domain, value);
    let dataset = service
        .registry
        .statistical_datasets()
        .get(&route.dataset)
        .ok_or(CursorError::Mismatch)?;
    let reference = digest(
        b"breg-statistical-list-v1",
        &json!({"dataset":route.dataset,"definition":dataset.definition_digest}),
    )?;
    Ok(CursorBinding {
        package_revision: service.identity.package_revision.clone(),
        schema_fingerprint: service.identity.schema_fingerprint.clone(),
        registry_revision: service.registry.version().to_owned(),
        route_id: route.id(),
        query_operation_id: route.id(),
        query_kind: CompiledQueryKind::List,
        selected_profile: context.selected_profile().to_owned(),
        principal_reference: Some(digest(
            b"breg-statistical-caller-v1",
            &json!(context.principal()),
        )?),
        purpose_reference: Some(digest(
            b"breg-statistical-purpose-v1",
            &json!(context.purpose()),
        )?),
        acting_for_reference: None,
        row_boundary_reference: digest(
            b"breg-statistical-boundaries-v1",
            &boundary_value(context),
        )?,
        projection_reference: reference.clone(),
        query_reference: reference.clone(),
        sort_reference: reference.clone(),
        scope_reference: reference,
        spatial_reference: None,
        representation: CursorRepresentation::Json,
        adapter: CursorAdapter::Native,
        page_size: limit,
        include_count: false,
        temporal_instant: None,
        selected_fields: Vec::new(),
    })
}

fn boundary_value(context: &AuthorizedRequestContext) -> Value {
    json!(context.row_boundaries().iter().map(|b|json!({
        "field":b.field(),"operator":match b.operator(){RowBoundaryOperator::Equals=>"equals",RowBoundaryOperator::In=>"in"},
        "values":b.values(),
    })).collect::<Vec<_>>())
}

/// Caller-filtered metadata never adds an entity grant for release readers.
pub(super) fn metadata(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Vec<Value> {
    service
        .registry
        .statistical_datasets()
        .values()
        .filter_map(|dataset| {
            let selected = options.access_profile().map(String::as_str);
            let context = authorize(service, dataset, Kind::List, claims, selected)
                .or_else(|| authorize(service, dataset, Kind::Live, claims, selected))
                .or_else(|| authorize(service, dataset, Kind::Exact, claims, selected))?;
            crate::statistical_artifacts::statistical_dataset_metadata_entry(
                dataset,
                context.selected_profile(),
            )
        })
        .collect()
}

pub(super) fn append_openapi(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    let mut datasets = BTreeMap::new();
    for dataset in service.registry.statistical_datasets().values() {
        let selected = options.access_profile().map(String::as_str);
        let Some(context) = authorize(service, dataset, Kind::List, claims, selected)
            .or_else(|| authorize(service, dataset, Kind::Live, claims, selected))
            .or_else(|| authorize(service, dataset, Kind::Exact, claims, selected))
        else {
            continue;
        };
        let profile = context.selected_profile();
        let mut dataset = dataset.clone();
        dataset.access_profiles.retain(|id, _| id == profile);
        dataset.live_profiles.retain(|id| id == profile);
        if let Some(exact_reads) = &mut dataset.exact_reads {
            exact_reads.readers.retain(|id| id == profile);
        }
        if let Some(releases) = &mut dataset.releases {
            releases.readers.retain(|id| id == profile);
            if releases.publisher != profile {
                releases.publisher.clear();
            }
        }
        datasets.insert(dataset.id.clone(), dataset);
    }
    crate::statistical_artifacts::append_statistics_openapi(
        paths,
        schemas,
        &datasets,
        service.registry.statistical_datasets(),
        true,
    );
}

pub(super) async fn unknown(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    correlation: &RequestCorrelation,
    method: &axum::http::Method,
) -> Response {
    refusal_for_operation(
        service,
        claims,
        None,
        correlation,
        super::unknown_route(),
        RefusalHttpMethod::from_request(method),
        "statistics.unknown",
        None,
    )
    .await
}

fn statistics_invalid_query_at(parameter: &'static str) -> Response {
    if crate::problem_location::is_query_parameter_location(parameter) {
        super::invalid_query_at(parameter)
    } else {
        invalid_query()
    }
}

/// The registry's calendar date at `now`, the "today" a live or stock
/// statistic counts on. A registry without a time zone is refused.
#[allow(clippy::result_large_err)] // HTTP errors carry their complete response.
fn statistics_today(
    registry: &CompiledRegistry,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<chrono::NaiveDate, Response> {
    registry.local_date(now).map_err(|_| unavailable())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_count_on_the_registry_local_date() {
        let source = serde_json::json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "statistics-today", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://statistics.example.test", "timezone": "Asia/Colombo"},
            "datasets": {"directory": {}},
            "recordTypes": {"site": { "primaryDataset": "directory", "route": "sites",
                "mutationMode": "mutable",
                "fields": [{"id": "code", "type": "string", "required": true,
                    "maximumLength": 32, "classification": "internal"}]}}
        });
        let project =
            crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let late_evening_utc = chrono::DateTime::parse_from_rfc3339("2026-10-30T23:30:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        // Colombo is already on 31 October at 23:30 UTC.
        assert_eq!(
            statistics_today(&registry, late_evening_utc).unwrap(),
            chrono::NaiveDate::from_ymd_opt(2026, 10, 31).unwrap()
        );
    }

    #[test]
    fn work_deadline_reserves_terminal_audit_without_extending_short_budgets() {
        let now = tokio::time::Instant::now();
        let outer = now + Duration::from_secs(10);
        assert_eq!(
            statistics_work_deadline(now, outer),
            outer - Duration::from_millis(500)
        );
        for budget in [
            Duration::ZERO,
            Duration::from_millis(50),
            Duration::from_millis(500),
        ] {
            assert_eq!(statistics_work_deadline(now, now + budget), now);
        }
        let expired = now - Duration::from_secs(1);
        assert_eq!(statistics_work_deadline(now, expired), expired);
    }

    #[test]
    fn statistical_parameters_are_bounded_and_unknown_names_are_not_echoed() {
        for raw in [
            "from=2025-01&from=2025-02",
            "unknown=secret",
            "$filter=hidden",
            "from=%GG",
        ] {
            assert!(Options::parse(Some(raw), Kind::Live).is_err());
        }
        assert_eq!(
            Options::parse(Some("limit=0"), Kind::List)
                .ok()
                .unwrap()
                .limit(),
            Err("limit")
        );
        assert!(Options::parse(Some("status=final"), Kind::Live).is_err());
        for parameter in ["from", "to", "status"] {
            assert!(crate::problem_location::is_query_parameter_location(
                parameter
            ));
            assert_eq!(
                statistics_invalid_query_at(parameter).status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            statistics_invalid_query_at("query").status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn statistical_accept_negotiation_respects_quality_and_zero_exclusion() {
        let headers = |accept: &str| {
            let mut h = HeaderMap::new();
            h.insert(ACCEPT, HeaderValue::from_str(accept).unwrap());
            h
        };
        assert!(negotiate(&headers("application/json;q=0.4,text/csv;q=0.8")));
        assert!(!negotiate(&headers("text/csv;q=0,application/json")));
        assert!(negotiate(&headers("TEXT/CSV;q=0.8,Application/JSON;q=0.4")));
        assert!(!negotiate(&headers("text/csv;q=0,application/json;q=0")));
        assert!(!negotiate(&headers("text/csv,application/json")));
        let mut repeated = headers("application/json;q=0.4");
        repeated.append(ACCEPT, HeaderValue::from_static("text/csv;q=0.8"));
        assert!(negotiate(&repeated));
        assert!(!negotiate(&headers("application/xml")));
        assert!(!negotiate(&HeaderMap::new()));
    }
}
