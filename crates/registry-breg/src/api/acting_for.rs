// SPDX-License-Identifier: Apache-2.0

//! HTTP admission helpers for `Registry-Acting-For` and the
//! `GET /v1/acting-for/parties` handler.

use std::cell::Cell;
use std::sync::Arc;

use axum::extract::{Extension, RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use registry_platform_authcommon::FailedCheck;
use registry_platform_oidc::ActorKind;
use uuid::Uuid;

use crate::acting_for::{
    check_acting_for_applicable, parse_acting_for_header, ActingForApplicabilityError,
    ActingForHeaderError, ACTING_FOR_HEADER,
};
use crate::contract::{ActorKindSource, FieldTypeSource};
use crate::correlation::RequestCorrelation;
use crate::model::{CompiledActionExecution, CompiledRegistry};
use crate::problem::ProblemCode;

use super::{
    fixed_problem, invalid_query, invalid_query_at, profile_not_authorized, refusal_problem,
    unavailable, ActingForPartiesPageInfo, ActingForPartiesRequest, ActingForParty,
    ActingForSourceQuery, AuthenticatedBearer, AuthorizedSurface, HttpService, ReadServiceError,
    RecordReadRefusal, VerifiedRequestClaims,
};

const MAX_PARTIES_LIMIT: u16 = 200;

#[derive(Clone, Copy)]
enum ActingForState {
    Unhandled,
    Handled,
    Bound(Uuid),
    Conflict,
}

tokio::task_local! {
    static ACTING_FOR: Cell<ActingForState>;
}

/// A refusal or a later batch item must not erase a previous binding.
/// Only requests carrying a valid header have a task-local scope.
pub(super) fn mark_acting_for_handled() {
    let _ = ACTING_FOR.try_with(|state| {
        if matches!(state.get(), ActingForState::Unhandled) {
            state.set(ActingForState::Handled);
        }
    });
}

/// All reads and writes in a request must agree on one party.
pub(super) fn mark_acting_for_bound(party: Uuid) {
    let _ = ACTING_FOR.try_with(|state| {
        state.set(match state.get() {
            ActingForState::Unhandled | ActingForState::Handled => ActingForState::Bound(party),
            ActingForState::Bound(bound) if bound == party => ActingForState::Bound(bound),
            _ => ActingForState::Conflict,
        });
    });
}

async fn run_without_echo(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if response.headers().contains_key(ACTING_FOR_HEADER) {
        tracing::error!("handler supplied a reserved Registry-Acting-For response header");
        return unavailable();
    }
    response
}

/// Refuse malformed or repeated headers before any handler or lookup runs.
/// Only a successful route that bound the requested party may echo it.
pub(super) async fn enforce_acting_for_header(request: Request, next: Next) -> Response {
    let requested = match parse_acting_for_header(request.headers()) {
        Ok(Some(party)) => party,
        Ok(None) => return run_without_echo(request, next).await,
        Err(ActingForHeaderError::Invalid) => return acting_for_invalid(),
    };
    ACTING_FOR
        .scope(Cell::new(ActingForState::Unhandled), async move {
            let mut response = run_without_echo(request, next).await;
            if !response.status().is_success() {
                return response;
            }
            match ACTING_FOR.with(Cell::get) {
                ActingForState::Bound(party) if party == requested => {
                    let value = HeaderValue::from_str(&party.to_string()).expect("canonical UUID");
                    response.headers_mut().insert(ACTING_FOR_HEADER, value);
                    response
                }
                ActingForState::Unhandled | ActingForState::Handled => acting_for_not_applicable(),
                // An internal fault that recurs for the same request. It
                // answers like BReg's other unattributable faults, 503
                // `source.unavailable` with no `Retry-After`. The route has
                // already answered, so a write may have committed; like any
                // 5xx it is an unknown outcome, settled by reading the Record
                // or resending a keyed write under the same key.
                ActingForState::Bound(_) | ActingForState::Conflict => {
                    tracing::error!("Registry-Acting-For binding mismatch");
                    unavailable()
                }
            }
        })
        .await
}

/// Route layer for endpoints that never accept `Registry-Acting-For` (discovery
/// metadata, GIS metadata, service-only notifier hooks).
pub(super) async fn refuse_not_applicable_layer(request: Request, next: Next) -> Response {
    match parse_acting_for_header(request.headers()) {
        Ok(None) => run_without_echo(request, next).await,
        Ok(Some(_)) => {
            mark_acting_for_handled();
            acting_for_not_applicable()
        }
        Err(ActingForHeaderError::Invalid) => acting_for_invalid(),
    }
}

pub(super) enum ActingForBindingError {
    Invalid,
    NotApplicable(Uuid),
}

pub(super) fn acting_for_invalid() -> Response {
    fixed_problem(ProblemCode::RequestActingForInvalid)
}

pub(super) fn acting_for_not_applicable() -> Response {
    fixed_problem(ProblemCode::RequestActingForNotApplicable)
}

pub(super) fn acting_for_not_held() -> Response {
    refusal_problem(ProblemCode::ActingForNotHeld, FailedCheck::Membership)
}

pub(super) fn acting_for_binding_problem(error: &ActingForBindingError) -> Response {
    match error {
        ActingForBindingError::Invalid => acting_for_invalid(),
        ActingForBindingError::NotApplicable(_) => acting_for_not_applicable(),
    }
}

pub(super) fn acting_for_binding_party(error: &ActingForBindingError) -> Option<Uuid> {
    match error {
        ActingForBindingError::Invalid => None,
        ActingForBindingError::NotApplicable(party) => Some(*party),
    }
}

pub(super) fn bind_record_acting_for(
    registry: &CompiledRegistry,
    surface: &mut AuthorizedSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> Result<(), ActingForBindingError> {
    bind_target_acting_for(headers, |party| {
        let targets =
            crate::acting_for::record_target(surface.entity, surface.context.selected_profile());
        check_acting_for_applicable(registry, targets, claims.actor_subject().is_some())?;
        surface.context = surface.context.clone().with_acting_for(Some(party));
        Ok(())
    })?;
    Ok(())
}

pub(super) fn bind_target_acting_for(
    headers: &HeaderMap,
    bind: impl FnOnce(Uuid) -> Result<(), ActingForApplicabilityError>,
) -> Result<Option<Uuid>, ActingForBindingError> {
    mark_acting_for_handled();
    let party = match parse_acting_for_header(headers) {
        Ok(Some(party)) => party,
        Ok(None) => return Ok(None),
        Err(ActingForHeaderError::Invalid) => return Err(ActingForBindingError::Invalid),
    };
    bind(party).map_err(|_| ActingForBindingError::NotApplicable(party))?;
    mark_acting_for_bound(party);
    Ok(Some(party))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ActingForPartiesResponse<'a> {
    register: &'a str,
    parties: Vec<ActingForParty>,
    page_info: ActingForPartiesPageInfo,
}

pub(super) async fn list_parties(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    AuthenticatedBearer(bearer): AuthenticatedBearer,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (claims, register) = bearer.into_parts();
    mark_acting_for_handled();
    match parse_acting_for_header(&headers) {
        Ok(None) => {}
        Ok(Some(party)) => {
            return audited_parties_refusal(
                &service,
                &claims,
                Some(party),
                acting_for_not_applicable(),
                &correlation,
            )
            .await;
        }
        Err(ActingForHeaderError::Invalid) => {
            return audited_parties_refusal(
                &service,
                &claims,
                None,
                acting_for_invalid(),
                &correlation,
            )
            .await;
        }
    }

    if claims.actor_subject().is_some() {
        return audited_parties_refusal(
            &service,
            &claims,
            None,
            profile_not_authorized(FailedCheck::Delegation),
            &correlation,
        )
        .await;
    }
    if claims.principal().is_none() {
        return audited_parties_refusal(
            &service,
            &claims,
            None,
            profile_not_authorized(FailedCheck::TokenClaims),
            &correlation,
        )
        .await;
    }

    let (limit, cursor) = match parse_parties_query(raw_query.as_deref()) {
        Ok(parsed) => parsed,
        Err(param) => {
            let problem = match param {
                Some(name) => invalid_query_at(name),
                None => invalid_query(),
            };
            return audited_parties_refusal(&service, &claims, None, problem, &correlation).await;
        }
    };

    let sources = eligible_party_sources(&service.registry, &claims);
    let claims_for_refusal = claims.clone();
    let correlation_for_refusal = correlation.clone();
    match service
        .records
        .list_acting_for_parties(ActingForPartiesRequest {
            claims,
            sources,
            limit,
            cursor,
            correlation,
        })
        .await
    {
        Ok(page) => match serde_json::to_vec(&ActingForPartiesResponse {
            register: &register,
            parties: page.parties,
            page_info: page.page_info,
        }) {
            Ok(body) => {
                let mut response = (StatusCode::OK, body).into_response();
                response.headers_mut().insert(
                    axum::http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                response.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                );
                response
            }
            Err(_) => unavailable(),
        },
        Err(ReadServiceError::CursorInvalid) => {
            audited_parties_refusal(
                &service,
                &claims_for_refusal,
                None,
                super::cursor_invalid(),
                &correlation_for_refusal,
            )
            .await
        }
        Err(ReadServiceError::ActingForNotHeld) => acting_for_not_held(),
        Err(_) => unavailable(),
    }
}

async fn audited_parties_refusal(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    acting_for: Option<Uuid>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    match service
        .records
        .refusal(RecordReadRefusal {
            refusal_reason: None,
            method: crate::model::HttpMethod::Get,
            operation_id: "acting-for.parties.list".to_owned(),
            target_record: None,
            principal: claims.principal().map(str::to_owned),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
            requester_client: claims.requester_client().map(str::to_owned),
            selected_access_profile: None,
            purpose_present: claims.purpose().is_some(),
            acting_for,
            correlation: correlation.clone(),
        })
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

fn parse_parties_query(
    raw: Option<&str>,
) -> Result<(Option<u16>, Option<String>), Option<&'static str>> {
    let mut limit: Option<u16> = None;
    let mut cursor: Option<String> = None;
    let Some(raw) = raw.filter(|value| !value.is_empty()) else {
        return Ok((None, None));
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            return Err(None);
        }
        let (key, value) = pair.split_once('=').ok_or(None)?;
        let key = percent_decode(key).ok_or(None)?;
        match key.as_str() {
            "limit" => {
                if limit.is_some() {
                    return Err(Some("limit"));
                }
                let value = percent_decode(value).ok_or(Some("limit"))?;
                let parsed: u16 = value.parse().map_err(|_| Some("limit"))?;
                if parsed == 0 || parsed > MAX_PARTIES_LIMIT || parsed.to_string() != value {
                    return Err(Some("limit"));
                }
                limit = Some(parsed);
            }
            "cursor" => {
                if cursor.is_some() {
                    return Err(Some("cursor"));
                }
                let value = percent_decode(value).ok_or(Some("cursor"))?;
                if value.is_empty() || value.len() > crate::query::MAX_CURSOR_TOKEN_BYTES {
                    return Err(Some("cursor"));
                }
                cursor = Some(value);
            }
            _ => return Err(None),
        }
    }
    Ok((limit, cursor))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hi = hex_nibble(bytes[index + 1])?;
                let lo = hex_nibble(bytes[index + 2])?;
                out.push((hi << 4) | lo);
                index += 3;
            }
            b'%' => return None,
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn eligible_party_sources(
    registry: &CompiledRegistry,
    claims: &VerifiedRequestClaims,
) -> Vec<ActingForSourceQuery> {
    let mut sources = Vec::new();
    for entity in registry.entities().values() {
        let Some(declaration) = entity.membership.as_ref() else {
            continue;
        };
        if let Some(requirements) = entity.access_requirements.as_ref() {
            if !requirements
                .required_scopes
                .iter()
                .all(|scope| claims.has_scope(scope))
            {
                continue;
            }
            if !requirements.allowed_purposes.is_empty()
                && !claims
                    .purpose()
                    .is_some_and(|purpose| requirements.allowed_purposes.contains(purpose))
            {
                continue;
            }
        }
        let Some(FieldTypeSource::Reference { target, .. }) = entity
            .fields
            .get(&declaration.key)
            .map(|field| &field.field_type)
        else {
            continue;
        };
        let mut admitted_profiles: Vec<String> = declaration
            .profiles
            .iter()
            .filter(|profile_id| {
                claims.reaches_profile(profile_id)
                    && profile_admits_claims(registry, profile_id, claims)
            })
            .cloned()
            .collect();
        admitted_profiles.sort();
        admitted_profiles.dedup();
        if !admitted_profiles.is_empty() {
            sources.push(ActingForSourceQuery {
                source_record_type: entity.id.clone(),
                key_record_type: target.clone(),
                admitted_profiles,
            });
        }
    }
    sources
}

fn profile_admits_claims(
    registry: &CompiledRegistry,
    profile_id: &str,
    claims: &VerifiedRequestClaims,
) -> bool {
    for entity in registry.entities().values() {
        if let Some(profile) = entity.access_profiles.get(profile_id) {
            return matches_profile_requirements(
                Some(profile.principal_claim.as_str()),
                &profile.required_scopes,
                &profile.required_purposes,
                profile.actor_kind,
                &profile.requester_clients,
                profile
                    .task_grant
                    .as_ref()
                    .map(|grant| grant.source_issuer.as_str()),
                claims,
            );
        }
    }
    for action in &registry.actions().actions {
        if let Some(grant) = action
            .permissions
            .iter()
            .find(|grant| grant.profile_id == profile_id)
        {
            return matches_profile_requirements(
                grant.principal_claim.as_deref(),
                &grant.required_scopes,
                &grant.required_purposes,
                grant.actor_kind,
                &grant.requester_clients,
                grant
                    .task_grant
                    .as_ref()
                    .map(|task_grant| task_grant.source_issuer.as_str()),
                claims,
            );
        }
        if let CompiledActionExecution::Proposal { proposal } = &action.execution {
            if let Some(grant) = proposal
                .permissions
                .iter()
                .find(|grant| grant.profile_id == profile_id)
            {
                return matches_profile_requirements(
                    grant.principal_claim.as_deref(),
                    &grant.required_scopes,
                    &grant.required_purposes,
                    grant.actor_kind,
                    &grant.requester_clients,
                    grant
                        .task_grant
                        .as_ref()
                        .map(|task_grant| task_grant.source_issuer.as_str()),
                    claims,
                );
            }
        }
    }
    false
}

fn matches_profile_requirements(
    principal_claim: Option<&str>,
    required_scopes: &std::collections::BTreeSet<String>,
    required_purposes: &std::collections::BTreeSet<String>,
    actor_kind: Option<ActorKindSource>,
    requester_clients: &std::collections::BTreeSet<String>,
    task_grant_source_issuer: Option<&str>,
    claims: &VerifiedRequestClaims,
) -> bool {
    if principal_claim != claims.principal_claim() || claims.principal().is_none() {
        return false;
    }
    if !required_scopes.iter().all(|scope| claims.has_scope(scope)) {
        return false;
    }
    if !required_purposes.is_empty()
        && !claims
            .purpose()
            .is_some_and(|purpose| required_purposes.contains(purpose))
    {
        return false;
    }
    // A delegated token never reaches this point, so a profile written for a
    // service or agent admits that principal like any other: it may list the
    // parties it holds membership rows for in its own right, as it may name
    // them with `Registry-Acting-For`.
    let expected = match actor_kind {
        None => None,
        Some(ActorKindSource::Human) => Some(ActorKind::Human),
        Some(ActorKindSource::Agent) => Some(ActorKind::Agent),
        Some(ActorKindSource::Service) => Some(ActorKind::Service),
    };
    if expected.is_some_and(|expected| claims.actor_kind() != Some(expected)) {
        return false;
    }
    if !requester_clients.is_empty()
        && !claims
            .requester_client()
            .is_some_and(|client| requester_clients.contains(client))
    {
        return false;
    }
    match (task_grant_source_issuer, claims.grant()) {
        (Some(source_issuer), Some(_)) => {
            if super::bind_task_grant(source_issuer, claims).is_err() {
                return false;
            }
        }
        (Some(_), None) | (None, Some(_)) => return false,
        (None, None) => {}
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::{middleware, routing::get, Router};
    use tower::ServiceExt as _;

    const PARTY: Uuid = Uuid::from_u128(0x0123_4567_89ab_4cde_8fab_0123_4567_89ab);

    async fn through_gate(header: Option<Uuid>, handler: fn() -> Response) -> Response {
        let app = Router::new()
            .route("/", get(move || std::future::ready(handler())))
            .route_layer(middleware::from_fn(enforce_acting_for_header));
        let mut request = Request::builder();
        if let Some(party) = header {
            request = request.header(ACTING_FOR_HEADER, party.to_string());
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn assert_problem(response: Response, status: StatusCode, code: &str) {
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
        // No refusal or fault here names a time after which it would succeed.
        assert!(!response
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER));
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["code"],
            code
        );
    }

    #[tokio::test]
    async fn echoes_the_bound_party_once_across_multiple_reads() {
        let response = through_gate(Some(PARTY), || {
            mark_acting_for_bound(PARTY);
            mark_acting_for_bound(PARTY);
            mark_acting_for_handled();
            StatusCode::OK.into_response()
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut values = response.headers().get_all(ACTING_FOR_HEADER).iter();
        assert_eq!(
            values.next(),
            Some(&HeaderValue::from_str(&PARTY.to_string()).unwrap())
        );
        assert_eq!(values.next(), None);
    }

    #[tokio::test]
    async fn handled_without_binding_is_not_applicable() {
        let response = through_gate(Some(PARTY), || {
            mark_acting_for_handled();
            StatusCode::OK.into_response()
        })
        .await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-not-applicable",
        )
        .await;
    }

    #[tokio::test]
    async fn ignored_header_is_not_applicable() {
        let response = through_gate(Some(PARTY), || StatusCode::OK.into_response()).await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-not-applicable",
        )
        .await;
    }

    #[tokio::test]
    async fn wrong_party_fails_closed_even_if_another_read_matches() {
        let response = through_gate(Some(PARTY), || {
            mark_acting_for_bound(Uuid::nil());
            mark_acting_for_bound(PARTY);
            StatusCode::OK.into_response()
        })
        .await;
        assert_problem(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "source.unavailable",
        )
        .await;
    }

    #[tokio::test]
    async fn mismatched_party_fails_closed() {
        let response = through_gate(Some(PARTY), || {
            mark_acting_for_bound(Uuid::nil());
            StatusCode::OK.into_response()
        })
        .await;
        assert_problem(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "source.unavailable",
        )
        .await;
    }

    #[tokio::test]
    async fn handler_cannot_supply_its_own_echo() {
        for header in [Some(PARTY), None] {
            let response = through_gate(header, || {
                mark_acting_for_bound(PARTY);
                [(ACTING_FOR_HEADER, PARTY.to_string())].into_response()
            })
            .await;
            assert_problem(
                response,
                StatusCode::SERVICE_UNAVAILABLE,
                "source.unavailable",
            )
            .await;
        }
    }

    #[tokio::test]
    async fn refusal_after_binding_passes_through_without_echo() {
        let response = through_gate(Some(PARTY), || {
            mark_acting_for_bound(PARTY);
            (StatusCode::NOT_FOUND, "concealed").into_response()
        })
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
        assert_eq!(
            to_bytes(response.into_body(), 4096).await.unwrap(),
            "concealed"
        );
    }

    #[tokio::test]
    async fn absent_header_has_no_echo() {
        let response = through_gate(None, || StatusCode::OK.into_response()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
    }
}
