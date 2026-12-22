// SPDX-License-Identifier: Apache-2.0
//! Governed, disclosure-controlled count datasets over the ordinary read policy.

use super::*;
use crate::audit::{
    begin_statistics_pre_io_audit, record_http_refusal_audit, statistics_terminal_entry,
    HttpRefusalAudit, PreIoAudit, PreIoAuditKind, ReadTerminalAudit, RefusalHttpMethod,
    StatisticsTerminalAudit, TerminalAudit, TerminalAuditOutcome,
};
use crate::correlation::{statistics_problem, statistics_problem_with_detail, RequestDeadline};
use crate::cursor::{
    CursorBinding, CursorContinuation, CursorError, CursorQuery, CursorQueryScope,
};
use crate::model::{CompiledStatisticalDataset, CompiledStatisticalDimensionDomain, HttpMethod};
use crate::postgres::{
    StatisticsDryRunRequest, StatisticsExactRequest, StatisticsLiveRequest,
    StatisticsPublishRequest, StatisticsReleaseDefinitionsRequest, StatisticsReleaseListCursor,
    StatisticsReleaseListRequest, StatisticsReleaseRefusal, StatisticsReleaseSelection,
    StatisticsSeriesRequest, StatisticsServiceError, StatisticsVersionReadRequest,
    StatisticsWithdrawalRequest,
};
use crate::problem::ProblemCode;
use crate::problem_location::STATISTICS_DIMENSION_PARAMETER_PREFIX;
use crate::statistics::{
    canonical_document, document_csv, is_valid_sha256_digest, CellFilter, CellFilterRefusal,
    ReadPeriods, ReleaseStatus, StatisticsDocument, WithdrawalReason,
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
    Definitions,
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
            Self::Definitions => "list-release-definitions",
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
                ("/releases:definitions", Kind::Definitions),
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
    if !service.registry.statistical_datasets().is_empty() {
        app = app.route(BATCH_READ_PATH, post(batch_read));
    }
    app
}

/// The batch read route, beside the dataset routes.
pub(super) const BATCH_READ_PATH: &str = "/v1/statistics:batch-read";
const BATCH_READ_OPERATION_ID: &str = "statistics.batch-read";
/// The most reads one batch carries.
const MAX_BATCH_READS: usize = 10;
/// The most cells one batch may predict, summed over its reads.
const MAX_BATCH_PREDICTED_CELLS: usize = crate::statistics::MAX_CELLS_PER_RESPONSE;
/// The largest batch answer.
const MAX_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// The largest batch request body: ten reads, each with its selection.
const MAX_BATCH_BODY_BYTES: usize = 64 * 1024;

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
    /// Each `dimension.{field}` parameter, by its caller-supplied field name.
    dimensions: BTreeMap<String, String>,
}
impl Options {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    /// Parse the query, or name the parameter at fault. A
    /// `dimension.{field}` name is caller input: `refused_parameter` decides
    /// whether it is echoed.
    fn parse(raw: Option<&str>, kind: Kind) -> Result<Self, String> {
        let mut result = Self::default();
        let Some(raw) = raw else { return Ok(result) };
        if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
            return Err("query".to_owned());
        }
        let selects = matches!(
            kind,
            Kind::Live | Kind::Exact | Kind::Series | Kind::Latest | Kind::Version
        );
        for pair in raw.split('&') {
            let (name, value) = pair.split_once('=').ok_or("query")?;
            let name = percent_decode(name).map_err(|_| "query")?;
            let value = percent_decode(value).map_err(|_| "query")?;
            if let Some(field) = name.strip_prefix(STATISTICS_DIMENSION_PARAMETER_PREFIX) {
                if !selects
                    || value.is_empty()
                    || result.dimensions.insert(field.to_owned(), value).is_some()
                {
                    return Err(name);
                }
                continue;
            }
            let key = match name.as_str() {
                "accessProfile" => "accessProfile",
                "from" => "from",
                "to" => "to",
                "status" => "status",
                "limit" => "limit",
                "cursor" => "cursor",
                "table" => "table",
                "measure" => "measure",
                "definitionDigest" => "definitionDigest",
                _ => return Err("query".to_owned()),
            };
            let allowed = key == "accessProfile"
                || (matches!(key, "table" | "measure") && selects)
                || (key == "definitionDigest"
                    && matches!(
                        kind,
                        Kind::List | Kind::Series | Kind::Latest | Kind::Version
                    ))
                || match kind {
                    Kind::Live | Kind::Exact => matches!(key, "from" | "to"),
                    Kind::Series => matches!(key, "from" | "to" | "status"),
                    Kind::List => matches!(key, "limit" | "cursor"),
                    Kind::Latest => key == "status",
                    _ => false,
                };
            if !allowed
                || value.is_empty()
                || (key == "definitionDigest" && !is_valid_sha256_digest(&value))
                || result.values.insert(name, value).is_some()
            {
                return Err(key.to_owned());
            }
        }
        Ok(result)
    }
    /// The cell selection the query names, read against the dataset.
    fn cell_filter(
        &self,
        dataset: &CompiledStatisticalDataset,
    ) -> Result<CellFilter, CellFilterRefusal> {
        CellFilter::for_dataset(
            dataset,
            self.get("table"),
            self.get("measure"),
            self.dimensions
                .iter()
                .map(|(field, value)| (field.as_str(), value.as_str())),
        )
    }
    /// The cell selection the query names, read against a stored document of an
    /// earlier definition.
    fn cell_filter_for_document(
        &self,
        document: &StatisticsDocument,
    ) -> Result<CellFilter, CellFilterRefusal> {
        CellFilter::for_document(
            document,
            self.get("table"),
            self.get("measure"),
            self.dimensions
                .iter()
                .map(|(field, value)| (field.as_str(), value.as_str())),
        )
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
    serve(
        &service,
        &route,
        &correlation,
        &claims,
        deadline.map(|Extension(deadline)| deadline.0),
        raw,
        &headers,
        &path,
        body,
        &mut None,
    )
    .await
}

/// Admit, audit, and answer one statistics request. A release read or write
/// leaves the release header it answered with in `answered`. A batch item
/// runs here as the GET it names.
#[allow(clippy::too_many_arguments)] // The request identity is the HTTP contract.
async fn serve(
    service: &HttpService,
    route: &Route,
    correlation: &RequestCorrelation,
    claims: &VerifiedRequestClaims,
    outer_deadline: Option<tokio::time::Instant>,
    raw: Option<String>,
    headers: &HeaderMap,
    path: &HashMap<String, String>,
    body: Body,
    answered: &mut Option<crate::statistics::ReleaseVersionHeader>,
) -> Response {
    let Some(dataset) = service.registry.statistical_datasets().get(&route.dataset) else {
        // Unknown IDs are caller input, so refusal auditing uses the fixed route kind.
        return refusal(
            service,
            &Route {
                dataset: String::new(),
                kind: route.kind,
            },
            claims,
            None,
            correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    };
    let selected = admission_profile(raw.as_deref());
    let context =
        match authorize_with_reason(service, dataset, route.kind, claims, selected.as_deref()) {
            Ok(context) => context,
            Err(RouteAdmissionError::Ambiguous(profiles)) => {
                return crate::correlation::ambiguous_access_profile_response(profiles);
            }
            Err(RouteAdmissionError::Refused(refusal)) => {
                let reason = (route.kind.method() == HttpMethod::Get
                    && refusal.reason == ReadRefusalReason::ProfileAdmission)
                    .then_some(refusal.reason);
                return refusal_with_reason(
                    service,
                    route,
                    claims,
                    selected.as_deref(),
                    correlation,
                    profile_not_authorized(refusal.check),
                    reason,
                )
                .await;
            }
        };
    super::acting_for::mark_acting_for_handled();
    match crate::acting_for::parse_acting_for_header(headers) {
        Ok(None) => {}
        Ok(Some(party)) => {
            return refusal_with_acting_for(
                service,
                route,
                claims,
                Some(context.selected_profile()),
                Some(party),
                correlation,
                super::acting_for::acting_for_not_applicable(),
                None,
            )
            .await;
        }
        Err(crate::acting_for::ActingForHeaderError::Invalid) => {
            return refusal_with_acting_for(
                service,
                route,
                claims,
                Some(context.selected_profile()),
                None,
                correlation,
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
                service,
                route,
                claims,
                Some(context.selected_profile()),
                correlation,
                statistics_invalid_query_at(&refused_parameter(dataset, field)),
            )
            .await;
        }
    };
    let is_earlier_definition = options
        .get("definitionDigest")
        .is_some_and(|digest| digest != dataset.definition_digest);
    let mut filter = if is_earlier_definition {
        None
    } else {
        match options.cell_filter(dataset) {
            Ok(filter) => Some(filter),
            Err(refusal_kind) => {
                return refusal(
                    service,
                    route,
                    claims,
                    Some(context.selected_profile()),
                    correlation,
                    cell_filter_problem(refusal_kind),
                )
                .await;
            }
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
            correlation,
        },
    )
    .await;
    let Ok(_attempt) = attempt else {
        return unavailable();
    };
    let now = chrono::Utc::now();
    let deadline = statistics_work_deadline(
        tokio::time::Instant::now(),
        outer_deadline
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
            service,
            route,
            dataset,
            &context,
            &options,
            &mut filter,
            period,
            version,
            headers,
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
    let mut query = json!({
        "from": options.get("from"),
        "to": options.get("to"),
        "status": options.get("status"),
    });
    if let Some(definition_digest) = options.get("definitionDigest") {
        query["definitionDigest"] = json!(definition_digest);
    }
    // A read without a selection keeps the reference it had before
    // selections existed.
    if let Some(filter) = filter.as_ref().filter(|filter| !filter.is_empty()) {
        query["selection"] = json!(filter);
    }
    let query_reference = service
        .cursors
        .binding_digest(b"breg-statistical-query-v1", &query)
        .ok();
    let row_boundary_reference = service
        .cursors
        .binding_digest(
            b"breg-statistical-boundary-v1",
            &boundary_value(service, &route.dataset, &context),
        )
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
                    hierarchy_move: None,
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
    if success {
        *answered = lifecycle.map(|lifecycle| lifecycle.header);
    }
    response
}

/// One read of a batch, the GET it stands for written as JSON.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BatchReadItem {
    dataset: String,
    operation: String,
    access_profile: Option<String>,
    definition_digest: Option<String>,
    from: Option<String>,
    to: Option<String>,
    status: Option<String>,
    period: Option<String>,
    version: Option<u64>,
    table: Option<String>,
    measure: Option<Vec<String>>,
    dimension: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchReadRequest {
    reads: Vec<BatchReadItem>,
}

/// A batch read the route can run: its route kind and the GET it stands for.
struct BatchRead {
    route: Route,
    raw_query: Option<String>,
    path: HashMap<String, String>,
    definition_digest: Option<String>,
    from: Option<String>,
    to: Option<String>,
    table: Option<String>,
    measure: Option<String>,
    dimensions: Vec<(String, String)>,
}

impl BatchRead {
    /// The read an item names, or `None` when it is malformed or carries a
    /// member its operation does not take.
    fn of(item: BatchReadItem) -> Option<Self> {
        let kind = match item.operation.as_str() {
            "read-live" => Kind::Live,
            "read-exact" => Kind::Exact,
            "read-released-series" => Kind::Series,
            "read-latest-release" => Kind::Latest,
            "read-release-version" => Kind::Version,
            _ => return None,
        };
        let takes = |member: &str| match kind {
            Kind::Live | Kind::Exact => matches!(member, "from" | "to"),
            Kind::Series => matches!(member, "definitionDigest" | "from" | "to" | "status"),
            Kind::Latest => matches!(member, "definitionDigest" | "period" | "status"),
            _ => matches!(member, "definitionDigest" | "period" | "version"),
        };
        let members = [
            ("definitionDigest", item.definition_digest.is_some()),
            ("from", item.from.is_some()),
            ("to", item.to.is_some()),
            ("status", item.status.is_some()),
            ("period", item.period.is_some()),
            ("version", item.version.is_some()),
        ];
        if members
            .iter()
            .any(|(member, present)| *present && !takes(member))
            || (matches!(kind, Kind::Latest | Kind::Version) && item.period.is_none())
            || (kind == Kind::Version && item.version.is_none())
        {
            return None;
        }
        // Each listed id or code is one comma-separated element of the query
        // parameter the list stands for.
        let listed = |values: &Vec<String>| {
            (!values.is_empty()
                && values
                    .iter()
                    .all(|value| !value.is_empty() && !value.contains(',')))
            .then(|| values.join(","))
        };
        let measure = match &item.measure {
            Some(values) => Some(listed(values)?),
            None => None,
        };
        let mut dimensions = Vec::new();
        for (field, codes) in item.dimension.iter().flatten() {
            dimensions.push((field.clone(), listed(codes)?));
        }
        let mut query = Vec::new();
        for (name, value) in [
            ("accessProfile", item.access_profile.as_deref()),
            ("definitionDigest", item.definition_digest.as_deref()),
            ("from", item.from.as_deref()),
            ("to", item.to.as_deref()),
            ("status", item.status.as_deref()),
            ("table", item.table.as_deref()),
            ("measure", measure.as_deref()),
        ] {
            if let Some(value) = value {
                query.push(format!("{name}={}", query_encode(value)));
            }
        }
        for (field, codes) in &dimensions {
            query.push(format!(
                "{}={}",
                query_encode(&format!("{STATISTICS_DIMENSION_PARAMETER_PREFIX}{field}")),
                query_encode(codes)
            ));
        }
        let mut path = HashMap::new();
        if let Some(period) = item.period {
            path.insert("period".to_owned(), period);
        }
        if let Some(version) = item.version {
            path.insert("version".to_owned(), version.to_string());
        }
        Some(Self {
            route: Route {
                dataset: item.dataset,
                kind,
            },
            raw_query: (!query.is_empty()).then(|| query.join("&")),
            path,
            definition_digest: item.definition_digest,
            from: item.from,
            to: item.to,
            table: item.table,
            measure,
            dimensions,
        })
    }

    /// The cells this read would return, counted before any statement runs
    /// as its own GET counts them. A read the caller cannot make, of a
    /// dataset it cannot see or with a refused selection, predicts none, so
    /// a concealed dataset's size never decides the batch.
    fn predicted_cells(
        &self,
        service: &HttpService,
        claims: &VerifiedRequestClaims,
        today: chrono::NaiveDate,
    ) -> usize {
        let (Some(backend), Some(dataset)) = (
            service.statistics.as_ref(),
            service
                .registry
                .statistical_datasets()
                .get(&self.route.dataset),
        ) else {
            return 0;
        };
        if self
            .definition_digest
            .as_deref()
            .is_some_and(|digest| digest != dataset.definition_digest)
        {
            return 0;
        }
        let selected = admission_profile(self.raw_query.as_deref());
        if authorize(
            service,
            dataset,
            self.route.kind,
            claims,
            selected.as_deref(),
        )
        .is_none()
        {
            return 0;
        }
        let Ok(filter) = CellFilter::for_dataset(
            dataset,
            self.table.as_deref(),
            self.measure.as_deref(),
            self.dimensions
                .iter()
                .map(|(field, codes)| (field.as_str(), codes.as_str())),
        ) else {
            return 0;
        };
        let (from, to) = (self.from.as_deref(), self.to.as_deref());
        let periods = match self.route.kind {
            Kind::Live => ReadPeriods::Live { from, to },
            Kind::Exact => ReadPeriods::Exact { from, to },
            Kind::Series => ReadPeriods::Series { from, to },
            _ => ReadPeriods::Release,
        };
        backend.predicted_cells(&dataset.id, periods, &filter, today)
    }
}

/// Percent-encode a query value, leaving only RFC 3986 unreserved bytes.
fn query_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// `POST /v1/statistics:batch-read`: up to ten statistics reads, run in
/// order, one at a time, under the request's deadline. Each read is
/// admitted, bounded, audited, and answered exactly as the GET it names,
/// under that GET's operation id. A malformed batch, or one whose reads
/// together predict more than 10,000 cells, is refused whole before any
/// statement runs. Each read is its own snapshot.
#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn batch_read(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    deadline: Option<Extension<RequestDeadline>>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    super::acting_for::mark_acting_for_handled();
    let refuse = |response: Response| {
        refusal_for_operation(
            &service,
            &claims,
            None,
            &correlation,
            response,
            HttpMethod::Post.into(),
            BATCH_READ_OPERATION_ID,
            None,
        )
    };
    // Statistics never act for a party: a batch naming one, or a stated
    // actor, is refused whole before any item reads, as its GET would be.
    match crate::acting_for::parse_acting_for_header(&headers) {
        Ok(None) => {}
        Ok(Some(_)) => return refuse(super::acting_for::acting_for_not_applicable()).await,
        Err(crate::acting_for::ActingForHeaderError::Invalid) => {
            return refuse(super::acting_for::acting_for_invalid()).await;
        }
    }
    if raw.is_some() {
        return refuse(statistics_invalid_query_at("query")).await;
    }
    if !single_content_type(&headers, "application/json") {
        return refuse(unsupported_media_type()).await;
    }
    let Ok(bytes) = to_bytes(body, MAX_BATCH_BODY_BYTES).await else {
        return refuse(invalid_request()).await;
    };
    let reads = parse_json_strict(&bytes)
        .ok()
        .and_then(|value| serde_json::from_value::<BatchReadRequest>(value).ok())
        .filter(|request| (1..=MAX_BATCH_READS).contains(&request.reads.len()))
        .and_then(|request| {
            request
                .reads
                .into_iter()
                .map(BatchRead::of)
                .collect::<Option<Vec<_>>>()
        });
    let Some(reads) = reads else {
        return refuse(invalid_request()).await;
    };
    let Ok(today) = statistics_today(&service.registry, chrono::Utc::now()) else {
        return unavailable();
    };
    let predicted = reads.iter().fold(0_usize, |total, read| {
        total.saturating_add(read.predicted_cells(&service, &claims, today))
    });
    if predicted > MAX_BATCH_PREDICTED_CELLS {
        return refuse(invalid_query()).await;
    }
    // A batch item never negotiates CSV, and the batch already refused any
    // acting-for header.
    let item_headers = HeaderMap::new();
    let outer = deadline.map(|Extension(deadline)| deadline.0);
    let mut results = Vec::with_capacity(reads.len());
    let mut refused = Vec::new();
    let mut returned_cells = 0_usize;
    for (index, read) in reads.into_iter().enumerate() {
        let mut answered = None;
        // Each item is its own audited request: a fresh request id under the
        // batch's trace.
        let item = correlation.read_item();
        let response = serve(
            &service,
            &read.route,
            &item,
            &claims,
            outer,
            read.raw_query,
            &item_headers,
            &read.path,
            Body::empty(),
            &mut answered,
        )
        .await;
        let status = response.status();
        let (parts, body) = response.into_parts();
        if !status.is_success() {
            refused.push((item, Response::from_parts(parts, Body::empty())));
        }
        let Ok(body) = to_bytes(body, MAX_BATCH_RESPONSE_BYTES).await else {
            return unavailable();
        };
        let Ok(body) = serde_json::from_slice::<Value>(&body) else {
            return unavailable();
        };
        if status.is_success() {
            let item_cells = body["tables"].as_array().map_or(0, |tables| {
                tables
                    .iter()
                    .filter_map(|table| table["cells"].as_array().map(Vec::len))
                    .sum()
            });
            returned_cells = returned_cells.saturating_add(item_cells);
            if returned_cells > MAX_BATCH_PREDICTED_CELLS {
                return refuse(invalid_query()).await;
            }
        }
        let mut result = json!({
            "index": index,
            "dataset": read.route.dataset,
            "operation": read.route.kind.name(),
            "status": status.as_u16(),
        });
        if status.is_success() {
            result["document"] = body;
            if let Some(header) = answered {
                result["release"] = json!({
                    "version": header.version,
                    "status": header.status,
                    "contentDigest": header.content_digest,
                });
            }
        } else {
            result["problem"] = body;
        }
        results.push(result);
    }
    let Ok(bytes) =
        registry_platform_canonical_json::canonicalize_json(&json!({ "results": results }))
    else {
        return unavailable();
    };
    if bytes.len() > MAX_BATCH_RESPONSE_BYTES {
        return refuse(invalid_query()).await;
    }
    // The batch answers 200, so each refused item records its own refusal,
    // once the batch answers: a batch that ends with another answer counts
    // nothing the caller did not see.
    for (item, response) in &refused {
        crate::correlation::record_noted_refusal(response, item);
    }
    bytes_response(bytes, "application/json", true)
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
    dataset: &CompiledStatisticalDataset,
    context: &AuthorizedRequestContext,
    options: &Options,
    filter: &mut Option<CellFilter>,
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
        Kind::List | Kind::Definitions | Kind::Publish | Kind::DryRun | Kind::Withdraw
    ) && negotiate(headers);
    if csv && options.get("table").is_none() {
        return Err(statistics_invalid_query_at("table"));
    }
    let result = match route.kind {
        Kind::Live => {
            let active_filter = filter.as_ref().ok_or_else(unavailable)?;
            backend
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
                .and_then(|d| selected_response(d, active_filter, csv))
        }
        Kind::Exact => {
            let active_filter = filter.as_ref().ok_or_else(unavailable)?;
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
                .and_then(|d| selected_response(d, active_filter, csv))
        }
        Kind::Series => {
            let from = options
                .get("from")
                .ok_or_else(|| statistics_invalid_query_at("from"))?;
            let to = options
                .get("to")
                .ok_or_else(|| statistics_invalid_query_at("to"))?;
            let document = backend
                .read_series(StatisticsSeriesRequest {
                    context,
                    dataset_id: &route.dataset,
                    from,
                    to,
                    selection,
                    definition_digest: options.get("definitionDigest"),
                    today,
                    deadline,
                })
                .await
                .map_err(service_problem)?;
            let resolved_filter = match filter {
                Some(existing) => existing,
                None => {
                    let parsed = options
                        .cell_filter_for_document(&document)
                        .map_err(cell_filter_problem)?;
                    filter.insert(parsed)
                }
            };
            selected_response(document, resolved_filter, csv)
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
                    definition_digest: options.get("definitionDigest"),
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
            let resolved_filter = match filter {
                Some(existing) => existing,
                None => {
                    let parsed = options
                        .cell_filter_for_document(&d)
                        .map_err(cell_filter_problem)?;
                    filter.insert(parsed)
                }
            };
            if csv || !resolved_filter.is_empty() {
                selected_response(d, resolved_filter, csv)
            } else {
                Ok((
                    bytes_response(stored.bytes, "application/json", true),
                    d.cell_count(),
                ))
            }
        }
        Kind::List => {
            let limit = options.limit().map_err(statistics_invalid_query_at)?;
            let definition_digest = options
                .get("definitionDigest")
                .unwrap_or(dataset.definition_digest.as_str());
            let binding = listing_binding(service, route, context, limit, definition_digest)
                .map_err(|_| unavailable())?;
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
                    definition_digest: options.get("definitionDigest"),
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
                    included_actions: Vec::new(),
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
        Kind::Definitions => {
            let definitions = backend
                .list_release_definitions(StatisticsReleaseDefinitionsRequest {
                    context,
                    dataset_id: &route.dataset,
                    deadline,
                })
                .await
                .map_err(service_problem)?;
            let bytes = serde_json::to_vec(&json!({ "definitions": definitions }))
                .map_err(|_| unavailable())?;
            Ok((bytes_response(bytes, "application/json", false), 0))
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

/// The document with only the selected cells, and the selection echoed. The
/// read's cell, period and computation bounds already counted the full read;
/// only the byte cap applies to what is returned.
#[allow(clippy::result_large_err)] // HTTP errors carry their complete response.
fn selected_response(
    mut document: StatisticsDocument,
    filter: &CellFilter,
    csv: bool,
) -> HttpResult {
    filter.apply(&mut document).map_err(cell_filter_problem)?;
    document_response(&document, csv)
}

fn cell_filter_problem(refusal: CellFilterRefusal) -> Response {
    match refusal {
        CellFilterRefusal::TableNotPublished => {
            statistics_problem(ProblemCode::StatisticsTableNotPublished, None)
        }
        other => statistics_invalid_query_at(&other.parameter()),
    }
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
        document.cell_count(),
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
        StatisticsServiceError::ReleaseRefused(reason) => match reason {
            StatisticsReleaseRefusal::NegativeValue => statistics_problem(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "negative-value")),
            ),
            StatisticsReleaseRefusal::PeriodNotEnded => statistics_problem(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "period-not-ended")),
            ),
            StatisticsReleaseRefusal::BeforeFirstPeriod => statistics_problem(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "before-first-period")),
            ),
            StatisticsReleaseRefusal::ProvisionalAfterFinal => statistics_problem(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "provisional-after-final")),
            ),
            StatisticsReleaseRefusal::AlreadyWithdrawn => statistics_problem(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "already-withdrawn")),
            ),
            StatisticsReleaseRefusal::CodeRemovedFromList {
                dimension,
                missing_codes,
            } => statistics_problem_with_detail(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "code-removed-from-list")),
                code_removed_from_list_detail(&dimension, &missing_codes),
            ),
            StatisticsReleaseRefusal::PeriodServedByEarlierSeries => statistics_problem_with_detail(
                ProblemCode::StatisticalDatasetReleaseRefused,
                Some(("refusalCode", "period-served-by-earlier-series")),
                "Withdraw the earlier releases of this period under another series before publishing it."
                    .to_owned(),
            ),
            StatisticsReleaseRefusal::CodeOutsidePeriodList { dimension } => {
                statistics_problem_with_detail(
                    ProblemCode::StatisticalDatasetReleaseRefused,
                    Some(("refusalCode", "code-outside-period-list")),
                    code_outside_period_list_detail(&dimension),
                )
            }
        },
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
        StatisticsServiceError::Busy => {
            let mut response = unavailable();
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
    }
}

fn code_outside_period_list_detail(dimension: &str) -> String {
    format!(
        "Dimension `{dimension}` has a Record in this period carrying a code outside the list of the period's first release. A period keeps that list."
    )
}

fn code_removed_from_list_detail(dimension: &str, missing_codes: &[String]) -> String {
    const MAX_DETAIL_CHARS: usize = 256;
    let prefix = format!("Dimension `{dimension}` lacks codes carried by stored releases: ");
    let mut detail = prefix;
    let mut added = 0_usize;
    for code in missing_codes.iter().take(5) {
        let separator = if added == 0 { "" } else { ", " };
        let candidate_chars =
            detail.chars().count() + separator.chars().count() + code.chars().count() + 1;
        if candidate_chars <= MAX_DETAIL_CHARS {
            detail.push_str(separator);
            detail.push_str(code);
            added += 1;
        } else if added == 0 {
            let budget = MAX_DETAIL_CHARS.saturating_sub(detail.chars().count() + 1);
            detail.extend(code.chars().take(budget));
            break;
        } else {
            break;
        }
    }
    detail.push('.');
    detail
}

fn listing_binding(
    service: &HttpService,
    route: &Route,
    context: &AuthorizedRequestContext,
    limit: u16,
    definition_digest: &str,
) -> Result<CursorBinding, CursorError> {
    let digest = |domain, value: &Value| service.cursors.binding_digest(domain, value);
    let reference = digest(
        b"breg-statistical-list-v1",
        &json!({"dataset": route.dataset, "definition": definition_digest}),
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
            &boundary_value(service, &route.dataset, context),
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

/// The `within` boundaries of a profile. Membership and consent probes are left
/// out, so the digest of a project without a hierarchy is the one earlier
/// releases wrote in the audit journal.
fn within_entries(
    entity: &crate::model::CompiledEntity,
    profile: &str,
) -> impl Iterator<Item = Value> {
    crate::membership::row_probes(entity, profile)
        .into_iter()
        .filter(|probe| probe.kind == crate::membership::RowProbeKind::Within)
        .map(|probe| {
            json!({
                "kind": "within",
                "fields": probe.fields,
                "source": probe.source,
            })
        })
}

fn boundary_value(
    service: &HttpService,
    dataset_id: &str,
    context: &AuthorizedRequestContext,
) -> Value {
    let mut entries = context
        .row_boundaries()
        .iter()
        .map(|b| {
            json!({
                "field": b.field(),
                "operator": match b.operator() {
                    RowBoundaryOperator::Equals => "equals",
                    RowBoundaryOperator::In => "in",
                },
                "values": b.values(),
            })
        })
        .collect::<Vec<_>>();
    // Include `within` boundaries by fields and source only; never include
    // resolved node IDs because reach is re-read on every page.
    if let Some(unit_entity) = service
        .registry
        .statistical_datasets()
        .get(dataset_id)
        .and_then(|dataset| service.registry.entities().get(&dataset.unit_entity_id))
    {
        entries.extend(within_entries(unit_entity, context.selected_profile()));
    }
    json!(entries)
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
            let mut entry = crate::statistical_artifacts::statistical_dataset_metadata_entry(
                dataset,
                context.selected_profile(),
            )?;
            // The grant on the dataset discloses these codes, so it discloses
            // their labels, whichever profile the Manifest projection names.
            for (index, dimension) in dataset.dimensions.iter().enumerate() {
                if let CompiledStatisticalDimensionDomain::Vocabulary { vocabulary } =
                    &dimension.domain
                {
                    entry["dimensions"][index]["codeLabels"] = json!(metadata::code_labels(
                        service.registry.manifest_projection(),
                        vocabulary,
                        &dimension.codes,
                    ));
                }
            }
            Some(entry)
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

fn statistics_invalid_query_at(parameter: &str) -> Response {
    if crate::problem_location::is_query_parameter_location(parameter) {
        crate::correlation::problem_response_with_field_path(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "The query request is invalid.",
            ProblemCode::QueryInvalid.code(),
            parameter,
        )
    } else {
        invalid_query()
    }
}

/// The parameter a refusal names. A `dimension.{field}` the dataset does not
/// declare is caller input and stops at its container, `dimension`.
fn refused_parameter(dataset: &CompiledStatisticalDataset, parameter: String) -> String {
    match parameter.strip_prefix(STATISTICS_DIMENSION_PARAMETER_PREFIX) {
        Some(field) if !dataset.dimensions.iter().any(|d| d.field == field) => {
            "dimension".to_owned()
        }
        _ => parameter,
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

    /// Earlier releases left memberships out of this digest, so the audit
    /// journal of an upgraded registry keeps one digest per boundary.
    #[test]
    fn a_membership_boundary_adds_nothing_to_the_statistics_digest() {
        let source = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../../products/breg/fixtures/organization-membership-access/registry.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        let project =
            crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let facility = &registry.entities()["facility"];
        assert!(!crate::membership::row_probes(facility, "member").is_empty());
        assert_eq!(within_entries(facility, "member").count(), 0);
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
        for parameter in ["from", "to", "status", "table", "definitionDigest"] {
            assert!(crate::problem_location::is_query_parameter_location(
                parameter
            ));
            assert_eq!(
                statistics_invalid_query_at(parameter).status(),
                StatusCode::BAD_REQUEST
            );
        }
        let valid_digest = format!("definitionDigest=sha256:{}", "a".repeat(64));
        for kind in [Kind::List, Kind::Series, Kind::Latest, Kind::Version] {
            assert!(
                Options::parse(Some(&valid_digest), kind).is_ok(),
                "{kind:?}"
            );
            assert_eq!(
                Options::parse(Some("definitionDigest=not-a-digest"), kind).err(),
                Some("definitionDigest".to_owned()),
                "{kind:?}"
            );
        }
        for kind in [
            Kind::Live,
            Kind::Exact,
            Kind::Definitions,
            Kind::Publish,
            Kind::DryRun,
            Kind::Withdraw,
        ] {
            assert_eq!(
                Options::parse(Some(&valid_digest), kind).err(),
                Some("definitionDigest".to_owned()),
                "{kind:?}"
            );
        }
        assert!(Options::parse(Some("table=district"), Kind::Live).is_ok());
        assert!(Options::parse(Some("table=district"), Kind::List).is_err());
        assert!(Options::parse(Some("table="), Kind::Live).is_err());
        assert!(Options::parse(Some("table=a&table=b"), Kind::Live).is_err());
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

    #[test]
    fn code_removed_from_list_detail_names_dimension_caps_at_five_codes_and_fits_problem_limit() {
        let codes: Vec<String> = (1..=7).map(|n| format!("code-{n}")).collect();
        let detail = code_removed_from_list_detail("district", &codes);
        assert!(detail.contains("district"));
        for n in 1..=5 {
            assert!(detail.contains(&format!("code-{n}")));
        }
        assert!(!detail.contains("code-6"));
        assert!(detail.chars().count() <= 256);

        let long_codes: Vec<String> = (1..=5).map(|n| format!("{n}{}", "x".repeat(60))).collect();
        let long_detail = code_removed_from_list_detail(&"d".repeat(64), &long_codes);
        assert!(long_detail.contains(&"d".repeat(64)));
        assert!(long_detail.chars().count() <= 256);

        let outside = code_outside_period_list_detail(&"d".repeat(64));
        assert!(outside.contains(&"d".repeat(64)));
        assert!(outside.chars().count() <= 256);
    }

    #[test]
    fn boundary_value_encodes_within_probe_kind_fields_and_source_without_node_ids() {
        let project_json = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "stats-within-test",
                "version": "1",
                "defaultLanguage": "en",
                "timezone": "UTC",
                "canonicalBaseIri": "https://stats-within.example.test"
            },
            "datasets": {"d": {}},
            "recordTypes": {
                "org-node": {
                    "primaryDataset": "d",
                    "route": "org-nodes",
                    "mutationMode": "mutable",
                    "classification": "public",
                    "hierarchy": {"parent": "parent-node"},
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 32, "required": true, "classification": "public"},
                        {"id": "parent-node", "type": "reference", "target": "org-node", "required": false, "classification": "public"}
                    ]
                },
                "assignment": {
                    "primaryDataset": "d",
                    "route": "assignments",
                    "mutationMode": "mutable",
                    "classification": "internal",
                    "membership": {
                        "key": "node",
                        "principal": "subject",
                        "active": "active",
                        "profiles": ["reader"]
                    },
                    "fields": [
                        {"id": "node", "type": "reference", "target": "org-node", "required": true, "classification": "internal"},
                        {"id": "subject", "type": "string", "maximumLength": 32, "required": true, "classification": "internal"},
                        {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
                    ]
                },
                "item": {
                    "primaryDataset": "d",
                    "route": "items",
                    "mutationMode": "mutable",
                    "classification": "public",
                    "fields": [
                        {"id": "home-node", "type": "reference", "target": "org-node", "required": true, "classification": "public"},
                        {"id": "alt-node", "type": "reference", "target": "org-node", "required": true, "classification": "public"},
                        {"id": "recorded-on", "type": "date", "required": true, "classification": "public"},
                        {"id": "active", "type": "boolean", "required": true, "classification": "public"}
                    ]
                }
            },
            "statisticalDatasets": {
                "item-counts": {
                    "recordType": "item",
                    "population": {"field": "active", "equals": true},
                    "period": {"type": "flow", "field": "recorded-on", "granularity": "month", "firstPeriod": "2026-01"},
                    "measures": {"total": {"type": "count"}},
                    "dimensions": [],
                    "disclosure": {"type": "exact-public-values"}
                }
            },
            "accessProfiles": {
                "publisher": {
                    "default": true,
                    "requiredScopes": ["stats:publish"],
                    "principalClaim": "sub",
                    "permissions": {
                        "records": [{
                            "recordType": "item",
                            "operations": ["get", "list"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["home-node", "alt-node", "recorded-on", "active"],
                            "filterableFields": ["recorded-on", "active"],
                            "allowCount": true
                        }],
                        "datasets": [{"dataset": "item-counts", "operations": ["publish", "read-releases"]}]
                    }
                },
                "reader": {
                    "requiredScopes": ["stats:read"],
                    "principalClaim": "sub",
                    "permissions": {
                        "records": [{
                            "recordType": "item",
                            "operations": ["get", "list"],
                            "rowBoundaries": [{"within": "org-node", "fields": ["home-node", "alt-node"], "membership": "assignment"}],
                            "readableFields": ["home-node", "alt-node", "recorded-on", "active"],
                            "filterableFields": ["recorded-on", "active"],
                            "allowCount": true
                        }],
                        "datasets": [{"dataset": "item-counts", "operations": ["read-live", "read-releases"]}]
                    }
                }
            }
        });
        let project =
            crate::contract::parse_project_json(&serde_json::to_vec(&project_json).unwrap())
                .unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let unit = &registry.entities()["item"];
        let encoded = Value::Array(within_entries(unit, "reader").collect());
        assert_eq!(
            encoded,
            json!([{
                "kind": "within",
                "fields": ["home-node", "alt-node"],
                "source": "assignment"
            }])
        );
    }
}
