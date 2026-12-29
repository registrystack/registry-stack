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
use registry_platform_oidc::call_context::{RunCorrelation, ACTING_FOR_ACTOR_HEADER};
use registry_platform_oidc::ActorKind;
use uuid::Uuid;

use crate::acting_for::{
    check_acting_for_applicable, parse_acting_for_header, parse_party_binding,
    ActingForHeaderError, ACTING_FOR_HEADER,
};
use crate::contract::{ActorKindSource, FieldTypeSource};
use crate::correlation::RequestCorrelation;
use crate::idempotency::PartyBinding;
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
    StatementPending,
    Bound,
    Conflict,
}

struct ActingForRequest {
    binding: PartyBinding,
    run: Option<RunCorrelation>,
    state: Cell<ActingForState>,
}

tokio::task_local! {
    static ACTING_FOR: ActingForRequest;
}

impl crate::audit::StatedAttribution {
    /// A fitted grant may need to audit a refused probe before a route binds
    /// the party. Run correlation neither consumes nor authorizes a statement.
    pub(crate) fn request_run(&self, party: Uuid) -> Option<RunCorrelation> {
        ACTING_FOR
            .try_with(|request| {
                if request.binding.party == party
                    && request.binding.stated_actor() == Some(self.actor.as_str())
                {
                    request.run.clone()
                } else {
                    None
                }
            })
            .ok()
            .flatten()
    }
}

/// A refusal or a later batch item must not erase a previous binding.
/// Only requests carrying a valid header have a task-local scope.
pub(super) fn mark_acting_for_handled() {
    let _ = ACTING_FOR.try_with(|request| {
        if matches!(request.state.get(), ActingForState::Unhandled) {
            request.state.set(ActingForState::Handled);
        }
    });
}

pub(super) fn mark_acting_for_bound(party: Uuid) {
    mark_acting_for_binding(party, None);
}

/// All reads and writes in a request must agree on one party.
/// Only a route that bound the stated actor may consume a statement.
pub(super) fn mark_acting_for_binding(party: Uuid, stated_actor: Option<&str>) {
    let _ = ACTING_FOR.try_with(|request| {
        if request.binding.party != party || request.binding.stated_actor() != stated_actor {
            request.state.set(ActingForState::Conflict);
        } else if !matches!(request.state.get(), ActingForState::Conflict) {
            request.state.set(ActingForState::Bound);
        }
    });
}

/// A derived Proposal read or link may reuse only a statement the primary
/// operation already admitted. The derived grant is checked independently.
pub(super) fn bound_statement() -> Option<PartyBinding> {
    ACTING_FOR
        .try_with(|request| {
            (matches!(request.state.get(), ActingForState::Bound)
                && request.binding.stated_actor().is_some())
            .then(|| request.binding.clone())
        })
        .ok()
        .flatten()
}

async fn run_without_echo(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if response.headers().contains_key(ACTING_FOR_HEADER)
        || response.headers().contains_key(ACTING_FOR_ACTOR_HEADER)
    {
        tracing::error!("handler supplied a reserved acting-for response header");
        return unavailable();
    }
    response
}

fn parse_run_headers(headers: &HeaderMap) -> Result<Option<RunCorrelation>, ActingForHeaderError> {
    let names = [
        "registry-run-id",
        "registry-run-step",
        "registry-run-attempt",
    ];
    if !names.iter().any(|name| headers.contains_key(*name)) {
        return Ok(None);
    }
    let [Some(id), Some(step), Some(attempt)] =
        names.map(|name| super::single_header(headers, name))
    else {
        return Err(ActingForHeaderError::Invalid);
    };
    let valid_names = [id, step].iter().all(|value| {
        (1..=128).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    if !valid_names || !attempt.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ActingForHeaderError::Invalid);
    }
    let attempt = attempt
        .parse::<u32>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or(ActingForHeaderError::Invalid)?;
    Ok(Some(RunCorrelation {
        id: id.to_owned(),
        step: step.to_owned(),
        attempt,
    }))
}

/// Refuse malformed or repeated headers before any handler or lookup runs.
/// Only a successful route that bound the requested party may echo it.
pub(super) async fn enforce_acting_for_header(request: Request, next: Next) -> Response {
    let binding = match parse_party_binding(request.headers()) {
        Ok(Some(binding)) => binding,
        Ok(None) => return run_without_echo(request, next).await,
        Err(ActingForHeaderError::Invalid) => return acting_for_invalid(),
    };
    // Let each route audit the refusal under its own operation. The
    // party-only parser rejects the statement before binding or lookup.
    let (initial, run) = if binding.stated_actor().is_some() {
        match parse_run_headers(request.headers()) {
            Ok(run) => (ActingForState::StatementPending, run),
            Err(ActingForHeaderError::Invalid) => return acting_for_invalid(),
        }
    } else {
        (ActingForState::Unhandled, None)
    };
    let party = binding.party;
    let admission = ActingForRequest {
        binding,
        run,
        state: Cell::new(initial),
    };
    ACTING_FOR
        .scope(admission, async move {
            let mut response = run_without_echo(request, next).await;
            if !response.status().is_success() {
                return response;
            }
            match ACTING_FOR.with(|request| request.state.get()) {
                ActingForState::Bound => {
                    let value = HeaderValue::from_str(&party.to_string()).expect("canonical UUID");
                    response.headers_mut().insert(ACTING_FOR_HEADER, value);
                    response
                }
                ActingForState::Unhandled | ActingForState::Handled => acting_for_not_applicable(),
                ActingForState::StatementPending => acting_for_invalid(),
                // An internal fault that recurs for the same request. It
                // answers like BReg's other unattributable faults, 503
                // `source.unavailable` with no `Retry-After`. The route has
                // already answered, so a write may have committed; like any
                // 5xx it is an unknown outcome, settled by reading the Record
                // or resending a keyed write under the same key.
                ActingForState::Conflict => {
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
    Statement(ProblemCode),
    NotApplicable(Uuid),
}

pub(super) fn acting_for_invalid() -> Response {
    if matches!(
        ACTING_FOR.try_with(|request| request.state.get()),
        Ok(ActingForState::StatementPending)
    ) {
        fixed_problem(ProblemCode::RequestActingForStatementNotAccepted)
    } else {
        fixed_problem(ProblemCode::RequestActingForInvalid)
    }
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
        ActingForBindingError::Statement(code) => fixed_problem(*code),
        ActingForBindingError::NotApplicable(_) => acting_for_not_applicable(),
    }
}

pub(super) fn acting_for_binding_party(error: &ActingForBindingError) -> Option<Uuid> {
    match error {
        ActingForBindingError::Invalid | ActingForBindingError::Statement(_) => None,
        ActingForBindingError::NotApplicable(party) => Some(*party),
    }
}

pub(super) fn bind_record_acting_for(
    registry: &CompiledRegistry,
    surface: &mut AuthorizedSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> Result<(), ActingForBindingError> {
    mark_acting_for_handled();
    let profile = surface.context.selected_profile();
    let source = surface
        .entity
        .access_profiles
        .get(profile)
        .ok_or(ActingForBindingError::Invalid)?
        .acting_for
        .as_ref();
    let binding = parse_party_binding(headers).map_err(|_| ActingForBindingError::Invalid)?;
    if binding.is_none() && source.is_none() {
        return Ok(());
    }
    let mut context = surface.context.clone();
    context
        .bind_record_party(binding, source)
        .map_err(ActingForBindingError::Statement)?;
    if let Some(binding) = context.party_binding() {
        let targets = crate::acting_for::record_target(surface.entity, profile);
        check_acting_for_applicable(registry, targets, claims.actor_subject().is_some())
            .map_err(|_| ActingForBindingError::NotApplicable(binding.party))?;
        mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    surface.context = context;
    Ok(())
}

pub(super) fn bind_action_acting_for(
    registry: &CompiledRegistry,
    surface: &mut super::actions::AuthorizedActionSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> Result<(), ActingForBindingError> {
    let grant = surface.grant;
    let applicable = |party| {
        check_acting_for_applicable(
            registry,
            grant.acting_for_targets(),
            claims.actor_subject().is_some(),
        )
        .map_err(|_| ActingForBindingError::NotApplicable(party))
    };
    if grant.acting_for.is_none() {
        return bind_target_acting_for(headers, |party| {
            applicable(party)?;
            surface
                .context
                .bind_action_party(Some(PartyBinding::direct(party)), None)
                .map_err(ActingForBindingError::Statement)
        });
    }
    mark_acting_for_handled();
    let binding = parse_party_binding(headers).map_err(|_| ActingForBindingError::Invalid)?;
    let mut context = surface.context.clone();
    context
        .bind_action_party(binding, grant.acting_for.as_ref())
        .map_err(ActingForBindingError::Statement)?;
    if let Some(binding) = context.party_binding() {
        applicable(binding.party)?;
        mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    surface.context = context;
    Ok(())
}

fn bind_target_acting_for(
    headers: &HeaderMap,
    bind: impl FnOnce(Uuid) -> Result<(), ActingForBindingError>,
) -> Result<(), ActingForBindingError> {
    mark_acting_for_handled();
    let party = match parse_acting_for_header(headers) {
        Ok(Some(party)) => party,
        Ok(None) => return Ok(()),
        Err(ActingForHeaderError::Invalid) => return Err(ActingForBindingError::Invalid),
    };
    bind(party)?;
    mark_acting_for_bound(party);
    Ok(())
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
            audit_context: crate::audit::RequestAuditContext::from_claims(claims),
            selected_access_profile: None,
            purpose_present: claims.purpose().is_some(),
            acting_for,
            party_basis: claims.party_basis(acting_for),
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

pub(super) fn eligible_party_sources(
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
                    && profile_uses_source(registry, profile_id, &entity.id)
            })
            .cloned()
            .collect();
        admitted_profiles.sort();
        admitted_profiles.dedup();
        if !admitted_profiles.is_empty() {
            let validity = declaration.validity.as_ref();
            let discloses = |field: Option<&String>| {
                field.is_some_and(|field| {
                    admitted_profiles
                        .iter()
                        .any(|profile_id| profile_reads_field(entity, profile_id, field))
                })
            };
            sources.push(ActingForSourceQuery {
                source_record_type: entity.id.clone(),
                key_record_type: target.clone(),
                discloses_valid_from: discloses(validity.and_then(|v| v.from.as_ref())),
                discloses_valid_until: discloses(validity.and_then(|v| v.until.as_ref())),
                admitted_profiles,
            });
        }
    }
    sources
}

/// A source declaration may list a profile none of whose grants it bounds.
/// Such a profile reaches no party through the source, so it lists none.
fn profile_uses_source(registry: &CompiledRegistry, profile_id: &str, source: &str) -> bool {
    let bounds = |boundaries: &[crate::model::CompiledMembershipBoundary]| {
        boundaries
            .iter()
            .any(|boundary| boundary.membership_entity == source)
    };
    registry
        .entities()
        .values()
        .any(|entity| bounds(crate::membership::boundaries(entity, profile_id)))
        || registry.actions().actions.iter().any(|action| {
            action
                .permissions
                .iter()
                .filter(|grant| grant.profile_id == profile_id)
                .flat_map(|grant| &grant.targets)
                .any(|target| bounds(&target.membership_boundaries))
                || matches!(&action.execution, CompiledActionExecution::Proposal { proposal }
                    if proposal
                        .permissions
                        .iter()
                        .filter(|grant| grant.profile_id == profile_id)
                        .flat_map(|grant| &grant.targets)
                        .any(|target| bounds(&target.membership_boundaries)))
        })
}

/// Validity is a field of the membership row. The list discloses it only to
/// a profile whose grant on the source reads it, as a Record read would.
fn profile_reads_field(
    entity: &crate::model::CompiledEntity,
    profile_id: &str,
    field: &str,
) -> bool {
    entity.access_profiles.get(profile_id).is_some_and(|grant| {
        crate::disclosure::plan(entity, profile_id)
            .response_fields(grant.readable_fields.as_set())
            .contains(field)
    })
}

fn profile_admits_claims(
    registry: &CompiledRegistry,
    profile_id: &str,
    claims: &VerifiedRequestClaims,
) -> bool {
    // The party list uses the caller's own authority. A statement grant cannot supply it.
    for entity in registry.entities().values() {
        if let Some(profile) = entity.access_profiles.get(profile_id) {
            if profile.acting_for.is_some() {
                return false;
            }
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
            if grant.acting_for.is_some() {
                return false;
            }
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
                if grant.acting_for.is_some() {
                    return false;
                }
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
    use axum::http::request::Builder;
    use axum::{middleware, routing::get, Router};
    use tower::ServiceExt as _;

    const PARTY: Uuid = Uuid::from_u128(0x0123_4567_89ab_4cde_8fab_0123_4567_89ab);
    const ID: (&str, &str) = ("registry-run-id", "run-1");
    const STEP: (&str, &str) = ("registry-run-step", "read");
    const ATTEMPT: (&str, &str) = ("registry-run-attempt", "1");

    fn party_request() -> Builder {
        Request::get("/").header(ACTING_FOR_HEADER, PARTY.to_string())
    }

    fn stated_request(run: &[(&'static str, &str)]) -> Builder {
        let mut request = party_request().header(ACTING_FOR_ACTOR_HEADER, "person-2");
        for &(name, value) in run {
            // Include opaque wire values so the gate itself sees the non-ASCII case.
            request = request.header(name, value.as_bytes());
        }
        request
    }

    async fn through_gate(request: Builder, handler: fn(HeaderMap) -> Response) -> Response {
        let app = Router::new()
            .route(
                "/",
                get(move |headers| std::future::ready(handler(headers))),
            )
            .route_layer(middleware::from_fn(enforce_acting_for_header));
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn assert_problem(response: Response, status: StatusCode, code: &str) {
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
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
    async fn a_statement_with_one_or_two_run_headers_or_a_malformed_one_is_invalid() {
        let invalid = async |headers: &[(&'static str, &str)]| {
            let response = through_gate(stated_request(headers), |_| {
                StatusCode::UNAUTHORIZED.into_response()
            })
            .await;
            assert_ne!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "reached handler with {headers:?}"
            );
            assert_problem(
                response,
                StatusCode::BAD_REQUEST,
                "request.acting-for-invalid",
            )
            .await;
        };

        for header in [ID, STEP, ATTEMPT] {
            invalid(&[header]).await;
            invalid(&[ID, STEP, ATTEMPT, header]).await;
        }
        invalid(&[ID, STEP]).await;
        invalid(&[ID, ATTEMPT]).await;
        invalid(&[STEP, ATTEMPT]).await;

        for value in ["", "a.b", "a/b", "a b", " a", "é", &"x".repeat(129)] {
            invalid(&[(ID.0, value), STEP, ATTEMPT]).await;
            invalid(&[ID, (STEP.0, value), ATTEMPT]).await;
        }
        for value in ["", "0", "00", "-1", "+1", " 1", "1.0", "1a", "4294967296"] {
            invalid(&[ID, STEP, (ATTEMPT.0, value)]).await;
        }
    }

    fn assert_party_echo(response: Response) {
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        let mut values = response.headers().get_all(ACTING_FOR_HEADER).iter();
        assert_eq!(
            values.next(),
            Some(&HeaderValue::from_str(&PARTY.to_string()).unwrap())
        );
        assert_eq!(values.next(), None);
    }

    #[tokio::test]
    async fn echoes_the_bound_party_once_across_multiple_reads() {
        let response = through_gate(party_request(), |_| {
            mark_acting_for_bound(PARTY);
            mark_acting_for_bound(PARTY);
            mark_acting_for_handled();
            StatusCode::OK.into_response()
        })
        .await;
        assert_party_echo(response);
    }

    #[tokio::test]
    async fn a_bound_statement_echoes_only_the_party_with_or_without_a_run() {
        for request in [stated_request(&[]), stated_request(&[ID, STEP, ATTEMPT])] {
            let response = through_gate(request, |headers| {
                assert!(crate::acting_for::parse_stated_actor(&headers)
                    .unwrap()
                    .is_some());
                mark_request_bound(&headers, PARTY);
                StatusCode::OK.into_response()
            })
            .await;
            assert_party_echo(response);
        }
    }

    fn mark_request_bound(headers: &HeaderMap, party: Uuid) {
        let actor = super::super::single_header(headers, ACTING_FOR_ACTOR_HEADER);
        mark_acting_for_binding(party, actor);
    }

    #[tokio::test]
    async fn a_different_actor_cannot_consume_the_request_statement() {
        let response = through_gate(stated_request(&[]), |_| {
            mark_acting_for_binding(PARTY, Some("other"));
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
    async fn binding_only_the_party_does_not_consume_a_statement() {
        let response = through_gate(stated_request(&[]), |_| {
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
    async fn an_unconsumed_statement_is_not_accepted() {
        let response = through_gate(stated_request(&[]), |_| StatusCode::OK.into_response()).await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        )
        .await;
    }

    #[tokio::test]
    async fn marking_a_request_handled_does_not_consume_a_statement() {
        let response = through_gate(stated_request(&[]), |_| {
            mark_acting_for_handled();
            StatusCode::OK.into_response()
        })
        .await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        )
        .await;
    }

    fn stating_grant(
        mut project: crate::RegistryProject,
        profile_id: &str,
        scope: &str,
    ) -> (CompiledRegistry, VerifiedRequestClaims) {
        use crate::contract::ActingForSource;

        let profile = project
            .access_profiles
            .iter_mut()
            .find(|profile| profile.id == profile_id)
            .unwrap();
        profile.actor_kind = Some(ActorKindSource::Service);
        profile.requester_clients = ["client".to_owned()].into();
        for grant in &mut profile.permissions.entities {
            grant.acting_for = Some(ActingForSource {
                source_label: format!("read-{}", grant.entity),
            });
        }
        let marker = Some(ActingForSource {
            source_label: "filing".into(),
        });
        profile.permissions.actions[0].acting_for = marker.clone();
        for grant in &mut profile.permissions.proposals {
            grant.acting_for = marker.clone();
        }
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let claims = VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            [scope.to_owned()].into(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(ActorKind::Service),
            Some("client".into()),
            None,
            None,
            Default::default(),
        )
        .unwrap();
        (registry, claims)
    }

    #[tokio::test]
    async fn stated_record_binding_keeps_the_service_and_the_selected_grant() {
        use crate::api::{
            authorize_profile_claims, check_profile_claims, AuthorizedRequestContext,
        };
        use crate::contract::Operation;

        let response = through_gate(stated_request(&[ID, STEP, ATTEMPT]), |headers| {
            let (registry, claims) = stating_grant(
                crate::parse_project_yaml(include_bytes!(
                    "../../../../products/breg/examples/household-head/registry.yaml"
                ))
                .unwrap(),
                "household-head",
                "registry:households:act",
            );
            let entity = &registry.entities()["benefit-application"];
            let grant = &entity.access_profiles["household-head"];
            assert!(authorize_profile_claims(grant, &claims).is_err());
            for operation in [Operation::Create, Operation::Get] {
                let route = registry
                    .routes()
                    .routes
                    .iter()
                    .find(|route| route.entity_id == entity.id && route.operation == operation)
                    .unwrap();
                let mut surface = AuthorizedSurface {
                    route,
                    entity,
                    response_entity: entity,
                    context: AuthorizedRequestContext::new(
                        claims.principal().map(str::to_owned),
                        None,
                        grant.id.clone(),
                        check_profile_claims(grant, &claims).unwrap(),
                    )
                    .with_audit_context(&claims),
                    readable_fields: grant.readable_fields.iter().cloned().collect(),
                    read_path: None,
                    admitted_profiles: vec![grant.id.clone()],
                };
                let party = party_request().body(Body::empty()).unwrap();
                for missing in [&HeaderMap::new(), party.headers()] {
                    let Err(error) =
                        bind_record_acting_for(&registry, &mut surface, &claims, missing)
                    else {
                        panic!("a stating grant requires an actor");
                    };
                    assert!(matches!(
                        error,
                        ActingForBindingError::Statement(
                            ProblemCode::RequestActingForStatementRequired
                        )
                    ));
                    assert!(acting_for_binding_party(&error).is_none());
                    assert!(surface.context.acting_for().is_none());
                    assert!(surface.context.audit_context().unwrap().stated.is_none());
                }
                assert!(bind_record_acting_for(&registry, &mut surface, &claims, &headers).is_ok());
                assert!(surface.context.principal() == Some("service"));
                assert!(surface.context.acting_for() == Some(PARTY));
                assert!(surface.context.party_binding() == bound_statement().as_ref());
                assert!(surface.context.party_basis().is_none());
                let stated = surface
                    .context
                    .audit_context()
                    .unwrap()
                    .stated
                    .as_ref()
                    .unwrap();
                assert!(stated.actor == "person-2");
                assert!(stated.source_label.as_deref() == Some("read-benefit-application"));
                assert!(bound_statement() == parse_party_binding(&headers).unwrap());
                let debug = format!("{:?}", surface.context);
                for private in ["service", "client", "person-2", &PARTY.to_string()] {
                    assert!(!debug.contains(private));
                }
            }
            StatusCode::OK.into_response()
        })
        .await;
        assert_party_echo(response);
    }

    #[tokio::test]
    async fn action_payload_refusal_awaits_the_fitted_grants_stated_audit() {
        use crate::audit::direct_call_context_tests::{lazy_pool, refusal_service};
        use crate::postgres::{
            ExpectedRegistryIdentity, PostgresRecordMutationService, RegistryLockKey,
        };
        use registry_platform_audit::AuditProfile;
        use std::time::Duration;

        let mut project = crate::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/guardian-for-child/registry.yaml"
        ))
        .unwrap();
        // The default is ineligible. Only the fitted profile may be journaled.
        let mut human = project
            .access_profiles
            .iter()
            .find(|p| p.id == "guardian")
            .unwrap()
            .clone();
        human.id = "human".into();
        human.default = true;
        project
            .entities
            .iter_mut()
            .find_map(|entity| entity.membership.as_mut())
            .unwrap()
            .profiles
            .insert(human.id.clone());
        project.access_profiles.push(human);
        let (registry, claims) = stating_grant(project, "guardian", "registry:guardianship:act");
        let registry = Arc::new(registry);
        let identity = ExpectedRegistryIdentity {
            package_id: "test".into(),
            database_id: "test".into(),
            package_digest: "package-digest".into(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".into(),
        };
        let (audit, capture) = crate::audit::test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap(),
        );
        let timeout = Duration::from_secs(1);
        let service = refusal_service(registry.clone(), &identity, &audit).with_postgres_mutations(
            Arc::new(PostgresRecordMutationService::new(
                lazy_pool(timeout),
                registry,
                identity.clone(),
                "test",
                RegistryLockKey::derive("test").unwrap(),
                timeout,
                audit.clone(),
            )),
        );
        let app = crate::api::router(Arc::new(service)).layer(Extension(claims));
        let request = || {
            Request::post("/v1/actions/submit-enrolment")
                .header(ACTING_FOR_HEADER, PARTY.to_string())
                .header(ACTING_FOR_ACTOR_HEADER, "person-2")
                .header(ID.0, ID.1)
                .header(STEP.0, STEP.1)
                .header(ATTEMPT.0, ATTEMPT.1)
                .header("content-type", "application/json")
                .header("idempotency-key", "refusal")
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_problem(response, StatusCode::BAD_REQUEST, "request.invalid").await;
        let entries = capture.entries();
        assert_eq!(entries.len(), 1);
        let record = &entries[0]["record"];
        assert_eq!(record["phase"], "refusal");
        assert_eq!(record["selectedAccessProfile"], "guardian");
        assert_eq!(record["basis"], "service-stated");
        assert_eq!(record["sourceLabel"], "filing");
        let hasher = audit.profile().key_hasher();
        let reference = |class, value| {
            hasher
                .audit_reference_hash(class, &identity.activation_id, value)
                .unwrap()
        };
        assert!(record["principalReference"] == reference("breg-principal-v1", "service"));
        assert!(record["actorReference"] == reference("breg-actor-v1", "person-2"));
        assert!(record["runReference"] == reference("breg-run-v1", ID.1));

        capture.fail_after(0);
        let response = app.oneshot(request()).await.unwrap();
        assert_problem(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "service.unavailable",
        )
        .await;
        assert_eq!(capture.entries().len(), 1);
    }

    #[tokio::test]
    async fn a_party_only_route_refuses_a_statement_before_binding() {
        let response = through_gate(stated_request(&[]), |headers| {
            let error = bind_target_acting_for(&headers, |_| panic!("party-only binding"))
                .expect_err("statement must be refused");
            acting_for_binding_problem(&error)
        })
        .await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        )
        .await;
    }

    #[tokio::test]
    async fn only_a_fitted_statement_audits_the_run_before_lookup() {
        use crate::audit::{
            record_http_refusal_audit, test_support, HttpRefusalAudit, RequestAuditContext,
        };
        use crate::model::HttpMethod;
        use crate::postgres::ExpectedRegistryIdentity;
        use registry_platform_audit::AuditProfile;
        use serde_json::json;

        let profile = AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap();
        let (audit, capture) = test_support::capturing(profile.clone());
        let identity = ExpectedRegistryIdentity {
            package_id: "test".into(),
            database_id: "test".into(),
            package_digest: "package-digest".into(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".into(),
        };
        let scope = identity.activation_id.clone();
        let correlation = RequestCorrelation::breg_created();
        let request_id = correlation.request_id().to_string();
        let trace_id = correlation.trace_id().as_str().to_owned();
        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    assert!(bound_statement().is_none());
                    for fitted in [false, true] {
                        let mut context = RequestAuditContext::client_only("client");
                        if fitted {
                            context.stated = Some(Box::new(crate::audit::StatedAttribution {
                                actor: "person-2".into(),
                                source_label: None,
                            }));
                        }
                        record_http_refusal_audit(
                            &audit,
                            &identity,
                            HttpRefusalAudit {
                                refusal_reason: None,
                                context: Some(context),
                                method: HttpMethod::Get.into(),
                                operation_id: "proposals.get",
                                target_record: None,
                                action_id: None,
                                principal: Some("service"),
                                caller_issuer: None,
                                selected_access_profile: fitted.then_some("member"),
                                purpose_present: false,
                                acting_for: Some(PARTY),
                                correlation: &correlation,
                            },
                        )
                        .await
                        .unwrap();
                    }
                    assert!(bound_statement().is_none());
                    acting_for_not_held()
                }),
            )
            .route_layer(middleware::from_fn(enforce_acting_for_header));
        let request = stated_request(&[ID, STEP, (ATTEMPT.0, "0042")]);
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_problem(response, StatusCode::FORBIDDEN, "acting-for.not-held").await;
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        let hasher = profile.key_hasher();
        let reference =
            |class: &str, value: &str| hasher.audit_reference_hash(class, &scope, value).unwrap();
        let mut expected = json!({
            "phase": "refusal", "method": "GET", "operationId": "proposals.get",
            "requestId": request_id, "traceId": trace_id, "activationId": scope,
            "purposePresent": false, "basis": "own-token",
            "principalReference": reference("breg-principal-v1", "service"),
            "clientReference": reference("breg-client-v1", "client"),
            "actingForReference": crate::audit::acting_for_reference(&hasher, &scope, PARTY).unwrap(),
        });
        assert!(entries[0]["record"] == expected);
        expected["selectedAccessProfile"] = json!("member");
        expected["basis"] = json!("service-stated");
        expected["actorReference"] = json!(reference("breg-actor-v1", "person-2"));
        expected["runReference"] = json!(reference("breg-run-v1", ID.1));
        expected["runStep"] = json!(STEP.1);
        expected["runAttempt"] = json!(42);
        assert!(entries[1]["record"]["runReference"] == expected["runReference"]);
        assert!(entries[1]["record"] == expected);
    }

    #[tokio::test]
    async fn a_bound_statement_preserves_a_mandate_refusal_without_echo() {
        let response = through_gate(stated_request(&[]), |headers| {
            mark_request_bound(&headers, PARTY);
            acting_for_not_held()
        })
        .await;
        assert_problem(response, StatusCode::FORBIDDEN, "acting-for.not-held").await;
    }

    #[tokio::test]
    async fn handled_without_binding_is_not_applicable() {
        let response = through_gate(party_request(), |_| {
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
        let response = through_gate(party_request(), |_| StatusCode::OK.into_response()).await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            "request.acting-for-not-applicable",
        )
        .await;
    }

    #[tokio::test]
    async fn wrong_party_fails_closed_even_if_another_read_matches() {
        let response = through_gate(party_request(), |_| {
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
        for request in [party_request(), stated_request(&[])] {
            let response = through_gate(request, |headers| {
                mark_request_bound(&headers, Uuid::nil());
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
    }

    #[tokio::test]
    async fn handler_cannot_supply_its_own_echo() {
        for request in [party_request(), Request::get("/")] {
            let response = through_gate(request, |_| {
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
    async fn handler_cannot_echo_a_stated_actor() {
        let response = through_gate(Request::get("/"), |_| {
            [(ACTING_FOR_ACTOR_HEADER, "person-2")].into_response()
        })
        .await;
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        assert_problem(
            response,
            StatusCode::SERVICE_UNAVAILABLE,
            "source.unavailable",
        )
        .await;
    }

    #[tokio::test]
    async fn refusal_after_binding_passes_through_without_echo() {
        let response = through_gate(party_request(), |_| {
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
        let response = through_gate(Request::get("/"), |_| StatusCode::OK.into_response()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
    }

    const OPENAPI_RUN_HEADERS: [&str; 3] = [
        "Registry-Run-Id",
        "Registry-Run-Step",
        "Registry-Run-Attempt",
    ];

    const HOUSEHOLD_HEAD_PROJECT_YAML: &[u8] =
        include_bytes!("../../../../products/breg/examples/household-head/registry.yaml");

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ExpectedStatementRow {
        StatementOnly,
        Mixed,
        OrdinaryParty,
        ClosedWithOrdinaryParty,
        ClosedWithoutParty,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ExpectedOperation {
        Present(ExpectedStatementRow),
        Absent,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ViewExpectations {
        unfiltered: ExpectedOperation,
        dual_unselected: ExpectedOperation,
        statement: ExpectedOperation,
        ordinary: ExpectedOperation,
    }

    const STMT: ExpectedStatementRow = ExpectedStatementRow::StatementOnly;
    const MIXED: ExpectedStatementRow = ExpectedStatementRow::Mixed;
    const ORD: ExpectedStatementRow = ExpectedStatementRow::OrdinaryParty;
    const CLOSED_PARTY: ExpectedStatementRow = ExpectedStatementRow::ClosedWithOrdinaryParty;
    const CLOSED: ExpectedStatementRow = ExpectedStatementRow::ClosedWithoutParty;

    const P_STMT: ExpectedOperation = ExpectedOperation::Present(STMT);
    const P_MIXED: ExpectedOperation = ExpectedOperation::Present(MIXED);
    const P_ORD: ExpectedOperation = ExpectedOperation::Present(ORD);
    const P_CLOSED_PARTY: ExpectedOperation = ExpectedOperation::Present(CLOSED_PARTY);
    const P_CLOSED: ExpectedOperation = ExpectedOperation::Present(CLOSED);
    const ABSENT: ExpectedOperation = ExpectedOperation::Absent;

    // Independent per-view expectations across unfiltered, dual-profile unselected,
    // single-profile / explicit stating, and single-profile / explicit ordinary documents.
    const VIEWS_STMT: ViewExpectations = ViewExpectations {
        unfiltered: P_STMT,
        dual_unselected: P_STMT,
        statement: P_STMT,
        ordinary: ABSENT,
    };
    const VIEWS_MIXED: ViewExpectations = ViewExpectations {
        unfiltered: P_MIXED,
        dual_unselected: P_MIXED,
        statement: P_STMT,
        ordinary: P_ORD,
    };
    const VIEWS_MIXED_NO_ORD_PARTY: ViewExpectations = ViewExpectations {
        unfiltered: P_MIXED,
        dual_unselected: P_MIXED,
        statement: P_STMT,
        ordinary: P_CLOSED,
    };
    const VIEWS_ORD: ViewExpectations = ViewExpectations {
        unfiltered: P_ORD,
        dual_unselected: P_ORD,
        statement: ABSENT,
        ordinary: P_ORD,
    };
    const VIEWS_ORD_NO_PARTY: ViewExpectations = ViewExpectations {
        unfiltered: P_CLOSED,
        dual_unselected: P_CLOSED,
        statement: ABSENT,
        ordinary: P_CLOSED,
    };
    const VIEWS_CLOSED_PARTY: ViewExpectations = ViewExpectations {
        unfiltered: P_CLOSED_PARTY,
        dual_unselected: P_CLOSED_PARTY,
        statement: ABSENT,
        ordinary: P_CLOSED_PARTY,
    };
    const VIEWS_CLOSED_ALL: ViewExpectations = ViewExpectations {
        unfiltered: P_CLOSED,
        dual_unselected: P_CLOSED,
        statement: P_CLOSED,
        ordinary: P_CLOSED,
    };
    const VIEWS_UNFILTERED_CLOSED: ViewExpectations = ViewExpectations {
        unfiltered: P_CLOSED,
        dual_unselected: ABSENT,
        statement: ABSENT,
        ordinary: ABSENT,
    };

    type StatementMatrixRow = (&'static str, &'static str, ViewExpectations);

    // Shared matrix for the primary statement fixture across unfiltered, dual-profile
    // unselected, single-profile / explicit stating, and single-profile / explicit ordinary views.
    const PRIMARY_STATEMENT_CASES: &[StatementMatrixRow] = &[
        // Row 1: statement grants only (Record, per-slot Attachment, Action, Proposal).
        (
            "patch",
            "/v1/records/benefit-applications/{record_id}",
            VIEWS_STMT,
        ),
        (
            "get",
            "/v1/records/benefit-applications/{record_id}/attachments/coord-only",
            VIEWS_STMT,
        ),
        ("post", "/v1/actions/file-application", VIEWS_STMT),
        (
            "post",
            "/v1/actions/file-application/target-conditions",
            VIEWS_STMT,
        ),
        ("post", "/v1/proposals/{proposal_id}/cancel", VIEWS_STMT),
        // Row 2: mixed statement and ordinary grants (Record, Attachment, Action, Proposal).
        (
            "get",
            "/v1/records/benefit-applications/{record_id}",
            VIEWS_MIXED,
        ),
        ("post", "/v1/records/benefit-applications", VIEWS_MIXED),
        (
            "post",
            "/v1/records/benefit-applications:batch",
            VIEWS_MIXED,
        ),
        (
            "get",
            "/v1/records/benefit-applications/{record_id}/attachments/shared-doc",
            VIEWS_MIXED_NO_ORD_PARTY,
        ),
        (
            "get",
            "/v1/records/delegate-headships/{record_id}",
            VIEWS_MIXED,
        ),
        ("post", "/v1/actions/submit-application", VIEWS_MIXED),
        (
            "post",
            "/v1/actions/submit-application/target-conditions",
            VIEWS_MIXED,
        ),
        (
            "post",
            "/v1/actions/propose-application/proposals",
            VIEWS_MIXED,
        ),
        ("get", "/v1/proposals", VIEWS_MIXED),
        ("get", "/v1/proposals/{proposal_id}", VIEWS_MIXED),
        ("post", "/v1/proposals/{proposal_id}/submit", VIEWS_MIXED),
        // Row 3: ordinary membership-bounded grants only (Record, Attachment, Action, Proposal).
        (
            "get",
            "/v1/records/benefit-applications/{record_id}/revisions",
            VIEWS_ORD,
        ),
        (
            "get",
            "/v1/records/benefit-applications/{record_id}/attachments/ordinary-only",
            VIEWS_ORD_NO_PARTY,
        ),
        ("post", "/v1/actions/direct-application", VIEWS_ORD),
        (
            "post",
            "/v1/actions/direct-application/target-conditions",
            VIEWS_ORD,
        ),
        ("post", "/v1/proposals/{proposal_id}/edit", VIEWS_ORD),
        // Row 4: operations closed to statements (Amendment 9 S1/S2 + party list).
        (
            "get",
            "/v1/records/delegate-headships:snapshot",
            VIEWS_CLOSED_PARTY,
        ),
        ("get", "/v1/records/delegate-headships", VIEWS_CLOSED_PARTY),
        (
            "get",
            "/v1/records/delegate-headships/{record_id}/notes",
            VIEWS_CLOSED_PARTY,
        ),
        (
            "patch",
            "/v1/records/delegate-headships/{record_id}",
            VIEWS_CLOSED_PARTY,
        ),
        (
            "post",
            "/v1/records/benefit-applications/ingestion-runs",
            VIEWS_ORD_NO_PARTY,
        ),
        (
            "get",
            "/v1/records/benefit-applications/ingestion-runs",
            VIEWS_ORD_NO_PARTY,
        ),
        // Closed route still advertised to authenticated callers carries no party/actor/run headers.
        ("get", "/v1/acting-for/parties", VIEWS_CLOSED_ALL),
    ];

    // Secondary batch-get and closed action-availability routes on the same statement fixture.
    const SECONDARY_STATEMENT_CASES: &[StatementMatrixRow] = &[
        // Secondary batch-get routes: mixed stating+ordinary emits Row 2,
        // ordinary-only stays as today (no party header).
        (
            "post",
            "/v1/records/benefit-applications:get",
            VIEWS_MIXED_NO_ORD_PARTY,
        ),
        (
            "post",
            "/v1/records/delegate-headships:get",
            VIEWS_MIXED_NO_ORD_PARTY,
        ),
        (
            "post",
            "/v1/records/households:get",
            VIEWS_MIXED_NO_ORD_PARTY,
        ),
        (
            "post",
            "/v1/records/household-headships:get",
            VIEWS_UNFILTERED_CLOSED,
        ),
        // Action availability refuses statements at runtime (Row 4).
        (
            "post",
            "/v1/actions/file-application/availability",
            VIEWS_UNFILTERED_CLOSED,
        ),
        (
            "post",
            "/v1/actions/submit-application/availability",
            VIEWS_CLOSED_PARTY,
        ),
        (
            "post",
            "/v1/actions/direct-application/availability",
            VIEWS_ORD,
        ),
    ];

    struct OpenApiStatementFixture {
        registry: Arc<CompiledRegistry>,
        app: Router,
        statement_caller: VerifiedRequestClaims,
        ordinary_caller: VerifiedRequestClaims,
        dual_profile_caller: VerifiedRequestClaims,
        missing_access_callers: Vec<(&'static str, VerifiedRequestClaims)>,
    }

    fn owned_items<C: FromIterator<String>>(values: &[&str]) -> C {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn acting_for_source(label: impl Into<String>) -> Option<crate::contract::ActingForSource> {
        Some(crate::contract::ActingForSource {
            source_label: label.into(),
        })
    }

    fn internal_pdf_slot(id: &str) -> crate::contract::RecordAttachmentSlotSource {
        crate::contract::RecordAttachmentSlotSource {
            id: id.to_owned(),
            maximum_bytes: 1024,
            content_types: vec!["application/pdf".to_owned()],
            classification: crate::contract::Classification::Internal,
            write_once: true,
        }
    }

    fn household_head_project(
        extra_membership_profiles: &[&str],
    ) -> crate::contract::RegistryProject {
        let mut project = crate::parse_project_yaml(HOUSEHOLD_HEAD_PROJECT_YAML).unwrap();
        let profiles = &mut project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "household-headship")
            .unwrap()
            .membership
            .as_mut()
            .unwrap()
            .profiles;
        for profile in extra_membership_profiles {
            profiles.insert((*profile).to_owned());
        }
        project
    }

    fn coordinator_profile_from(
        base: &crate::contract::ProjectAccessProfileSource,
    ) -> crate::contract::ProjectAccessProfileSource {
        let mut coordinator = base.clone();
        coordinator.id = "coordinator".to_owned();
        coordinator.actor_kind = Some(ActorKindSource::Service);
        coordinator.requester_clients = ["coordinator-client".to_owned()].into();
        coordinator.required_scopes = ["registry:households:coordinate".to_owned()].into();
        coordinator
    }

    fn restrict_coordinator_to_application_read(
        coordinator: &mut crate::contract::ProjectAccessProfileSource,
    ) {
        use crate::contract::Operation;

        coordinator
            .permissions
            .entities
            .retain(|grant| grant.entity == "benefit-application");
        let grant = &mut coordinator.permissions.entities[0];
        grant.operations = [Operation::Get].into_iter().collect();
        grant.writable_fields.clear();
        grant.revision_access = false;
        grant.provenance_fields.clear();
        grant.acting_for = acting_for_source("record-benefit-application");
    }

    fn unfiltered_openapi_json(registry: &CompiledRegistry) -> serde_json::Value {
        let artifact = registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("generated/openapi.json artifact");
        serde_json::from_slice(&artifact.bytes).expect("generated OpenAPI JSON")
    }

    fn compile_unfiltered_openapi(
        project: &crate::contract::RegistryProject,
        context: &str,
    ) -> serde_json::Value {
        let registry = crate::compile_project(project, &[], crate::CompileProfile::Authoring)
            .unwrap_or_else(|err| panic!("{context} compiles: {err:?}"));
        unfiltered_openapi_json(&registry)
    }

    fn claims_for_scopes(
        principal: &str,
        scopes: &[&str],
        actor_kind: ActorKind,
        client: Option<&str>,
    ) -> VerifiedRequestClaims {
        VerifiedRequestClaims::authenticated(
            "sub",
            principal,
            owned_items(scopes),
            None,
            Default::default(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(actor_kind),
            client.map(str::to_owned),
            None,
            None,
            Default::default(),
        )
        .unwrap()
    }

    fn claims_for(
        principal: &str,
        scope: &str,
        actor_kind: ActorKind,
        client: Option<&str>,
    ) -> VerifiedRequestClaims {
        claims_for_scopes(principal, &[scope], actor_kind, client)
    }

    fn openapi_statement_fixture() -> OpenApiStatementFixture {
        use crate::audit::direct_call_context_tests::{lazy_pool, refusal_service};
        use crate::contract::{
            ActionConcurrency, ActionExecutionSource, BatchSource, FieldTypeSource, Operation,
            ReadPathPermissionSource, ReadPathSource,
        };
        use crate::model::ProposalOperation;
        use crate::postgres::{
            ExpectedRegistryIdentity, PostgresRecordMutationService, RegistryLockKey,
        };
        use registry_platform_audit::AuditProfile;
        use std::time::Duration;

        let mut project = household_head_project(&["coordinator", "service-ordinary"]);
        project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "household")
            .unwrap()
            .fields
            .iter_mut()
            .find(|field| field.id == "address")
            .unwrap()
            .encrypted = true;
        let headship_index = project
            .entities
            .iter()
            .position(|entity| entity.id == "household-headship")
            .unwrap();

        // Second membership source bounded one level deep over household-headship so
        // List, relationship List, Snapshot, and writes on a membership source are
        // exercised as Row 4 closed routes.
        let mut delegate_headship = project.entities[headship_index].clone();
        delegate_headship.id = "delegate-headship".to_owned();
        delegate_headship.route = "delegate-headships".to_owned();
        delegate_headship.read_paths = vec![ReadPathSource {
            id: "notes".to_owned(),
            through: "delegate-link".to_owned(),
            to: "delegate-note".to_owned(),
            route: "notes".to_owned(),
        }];
        let mut delegate_note = project
            .entities
            .iter()
            .find(|entity| entity.id == "household")
            .unwrap()
            .clone();
        delegate_note.id = "delegate-note".to_owned();
        delegate_note.route = "delegate-notes".to_owned();
        delegate_note
            .fields
            .retain(|field| field.id == "household-code");
        let mut delegate_link = delegate_headship.clone();
        delegate_link.id = "delegate-link".to_owned();
        delegate_link.route = "delegate-links".to_owned();
        delegate_link.membership = None;
        delegate_link.read_paths.clear();
        let household_ref = delegate_headship
            .fields
            .iter()
            .find(|field| field.id == "household")
            .unwrap()
            .clone();
        let mut delegate_ref = household_ref.clone();
        delegate_ref.id = "delegate".to_owned();
        if let FieldTypeSource::Reference { target, .. } = &mut delegate_ref.field_type {
            *target = "delegate-headship".to_owned();
        }
        let mut note_ref = household_ref;
        note_ref.id = "note".to_owned();
        if let FieldTypeSource::Reference { target, .. } = &mut note_ref.field_type {
            *target = "delegate-note".to_owned();
        }
        delegate_link.fields = vec![delegate_ref, note_ref];
        project.entities.push(delegate_headship);
        project.entities.push(delegate_note);
        project.entities.push(delegate_link);

        let application = project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "benefit-application")
            .unwrap();
        application.batch = Some(BatchSource {
            maximum_items: 10,
            maximum_bytes: 65_536,
        });
        application.attachments = vec![
            internal_pdf_slot("coord-only"),
            internal_pdf_slot("shared-doc"),
            internal_pdf_slot("ordinary-only"),
        ];

        let propose_action = project.actions[0].clone();
        for id in [
            "file-application",
            "submit-application",
            "direct-application",
        ] {
            let mut action = propose_action.clone();
            action.id = id.to_owned();
            action.execution = ActionExecutionSource::Immediate {
                concurrency: ActionConcurrency::default(),
            };
            action.commit_guards.targets.push(
                serde_json::from_value(serde_json::json!({
                    "input": "household",
                    "revision": "unchanged"
                }))
                .unwrap(),
            );
            action.commit_guards.targets.push(
                serde_json::from_value(serde_json::json!({
                    "input": "household",
                    "when": {"field": "household-code", "equals": "HH-001"},
                    "reason": "wrong-household"
                }))
                .unwrap(),
            );
            project.actions.push(action);
        }

        let head_index = project
            .access_profiles
            .iter()
            .position(|profile| profile.id == "household-head")
            .unwrap();
        let mut coordinator = coordinator_profile_from(&project.access_profiles[head_index]);

        // Ordinary membership-bounded profile: keeps mixed and ordinary-only operations.
        let head = &mut project.access_profiles[head_index];
        let head_application = head
            .permissions
            .entities
            .iter_mut()
            .find(|grant| grant.entity == "benefit-application")
            .unwrap();
        head_application.operations.remove(&Operation::Patch);
        head_application.operations.insert(Operation::Batch);
        head_application.readable_attachments = owned_items(&["shared-doc", "ordinary-only"]);
        let mut head_delegate = head_application.clone();
        head_delegate.entity = "delegate-headship".to_owned();
        head_delegate.operations = [
            Operation::Get,
            Operation::List,
            Operation::Snapshot,
            Operation::Patch,
        ]
        .into_iter()
        .collect();
        head_delegate.readable_fields = owned_items(&["household", "active", "valid-until"]);
        head_delegate.writable_fields = owned_items(&["valid-until"]);
        head_delegate.readable_attachments.clear();
        head_delegate.revision_access = false;
        head_delegate.provenance_fields.clear();
        head_delegate.read_paths = vec![ReadPathPermissionSource {
            path: "notes".to_owned(),
            readable_fields: owned_items(&["household-code"]),
            readable_fields_ceiling: None,
            filterable_fields: Default::default(),
            sortable_fields: Default::default(),
            allow_count: false,
        }];
        head.permissions.entities.push(head_delegate.clone());

        let base_action_grant = head.permissions.actions[0].clone();
        let invoke_grant = |id: &str, acting_for: Option<crate::contract::ActingForSource>| {
            let mut grant = base_action_grant.clone();
            grant.action = id.to_owned();
            grant.operations = [Operation::Invoke].into_iter().collect();
            grant.results = owned_items(&["application"]);
            grant.acting_for = acting_for;
            grant
        };
        for id in ["submit-application", "direct-application"] {
            head.permissions.actions.push(invoke_grant(id, None));
        }
        head.permissions.proposals[0]
            .operations
            .remove(&ProposalOperation::Cancel);

        // Ordinary service profile held alongside coordinator by dual_profile_caller.
        let mut service_ordinary = head.clone();
        service_ordinary.id = "service-ordinary".to_owned();
        service_ordinary.actor_kind = Some(ActorKindSource::Service);
        service_ordinary.requester_clients = ["coordinator-client".to_owned()].into();
        service_ordinary.required_scopes = ["registry:households:service".to_owned()].into();
        project.access_profiles.push(service_ordinary);

        // Stating service profile: owns statement-only routes and shares mixed routes.
        let coord_application = coordinator
            .permissions
            .entities
            .iter_mut()
            .find(|grant| grant.entity == "benefit-application")
            .unwrap();
        coord_application.operations = [
            Operation::Get,
            Operation::List,
            Operation::Create,
            Operation::Patch,
            Operation::Batch,
        ]
        .into_iter()
        .collect();
        coord_application.readable_attachments = owned_items(&["coord-only", "shared-doc"]);
        coord_application.revision_access = false;
        coord_application.provenance_fields.clear();
        coordinator.permissions.entities.push(head_delegate);
        for grant in &mut coordinator.permissions.entities {
            grant.acting_for = acting_for_source(format!("record-{}", grant.entity));
        }
        let filing = acting_for_source("filing");
        coordinator.permissions.actions[0].acting_for = filing.clone();
        for id in ["file-application", "submit-application"] {
            coordinator
                .permissions
                .actions
                .push(invoke_grant(id, filing.clone()));
        }
        let coord_proposal = &mut coordinator.permissions.proposals[0];
        coord_proposal.operations = [
            ProposalOperation::Get,
            ProposalOperation::List,
            ProposalOperation::Submit,
            ProposalOperation::Cancel,
        ]
        .into_iter()
        .collect();
        coord_proposal.acting_for = filing;
        project.access_profiles.push(coordinator);

        let registry = Arc::new(
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring)
                .expect("statement OpenAPI fixture compiles"),
        );
        let identity = ExpectedRegistryIdentity {
            package_id: "test".into(),
            database_id: "test".into(),
            package_digest: "package-digest".into(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".into(),
        };
        let (audit, _) = crate::audit::test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap(),
        );
        let timeout = Duration::from_secs(1);
        let service = refusal_service(registry.clone(), &identity, &audit).with_postgres_mutations(
            Arc::new(PostgresRecordMutationService::new(
                lazy_pool(timeout),
                registry.clone(),
                identity,
                "test",
                RegistryLockKey::derive("test").unwrap(),
                timeout,
                audit,
            )),
        );
        let app = crate::api::router(Arc::new(service));
        let statement_caller = claims_for(
            "coordinator-service",
            "registry:households:coordinate",
            ActorKind::Service,
            Some("coordinator-client"),
        );
        let ordinary_caller = claims_for(
            "person-1",
            "registry:households:act",
            ActorKind::Human,
            None,
        );
        let dual_profile_caller = claims_for_scopes(
            "coordinator-service",
            &[
                "registry:households:coordinate",
                "registry:households:service",
            ],
            ActorKind::Service,
            Some("coordinator-client"),
        );
        let missing_access_callers = [
            (
                "wrong-client",
                "coordinator-service",
                "registry:households:coordinate",
                ActorKind::Service,
                Some("other-client"),
            ),
            (
                "wrong-scope",
                "coordinator-service",
                "registry:households:other",
                ActorKind::Service,
                Some("coordinator-client"),
            ),
            (
                "wrong-actor-kind",
                "person-1",
                "registry:households:coordinate",
                ActorKind::Human,
                Some("coordinator-client"),
            ),
            (
                "unprivileged-human",
                "person-1",
                "registry:households:other",
                ActorKind::Human,
                None,
            ),
        ]
        .into_iter()
        .map(|(label, principal, scope, kind, client)| {
            (label, claims_for(principal, scope, kind, client))
        })
        .collect();
        OpenApiStatementFixture {
            registry,
            app,
            statement_caller,
            ordinary_caller,
            dual_profile_caller,
            missing_access_callers,
        }
    }

    async fn fetch_caller_openapi_at(
        app: &Router,
        uri: &str,
        claims: &VerifiedRequestClaims,
    ) -> Response {
        app.clone()
            .oneshot(
                Request::get(uri)
                    .extension(claims.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn fetch_caller_openapi(app: &Router, claims: &VerifiedRequestClaims) -> Response {
        fetch_caller_openapi_at(app, "/openapi.json", claims).await
    }

    async fn fetch_caller_openapi_json_at(
        app: &Router,
        uri: &str,
        claims: &VerifiedRequestClaims,
        label: &str,
    ) -> serde_json::Value {
        let response = fetch_caller_openapi_at(app, uri, claims).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{label} GET {uri} failed: {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).expect("caller-filtered OpenAPI JSON")
    }

    async fn fetch_caller_openapi_json(
        app: &Router,
        claims: &VerifiedRequestClaims,
        label: &str,
    ) -> serde_json::Value {
        fetch_caller_openapi_json_at(app, "/openapi.json", claims, label).await
    }

    fn header_parameter<'a>(
        operation: &'a serde_json::Value,
        name: &str,
    ) -> Option<&'a serde_json::Value> {
        let matches = operation["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|param| {
                param["in"] == "header"
                    && param["name"]
                        .as_str()
                        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
            })
            .collect::<Vec<_>>();
        assert!(
            matches.len() <= 1,
            "duplicate header parameter {name}: {matches:?}"
        );
        matches.into_iter().next()
    }

    fn assert_single_sentence(description: &str, context: &str) {
        assert!(
            !description.is_empty(),
            "{context}: description must not be empty"
        );
        assert!(
            description.ends_with('.'),
            "{context}: description must end with a period: {description:?}"
        );
        assert!(
            !description.contains(". "),
            "{context}: description must be one sentence: {description:?}"
        );
    }

    fn assert_all_or_none_wording(description: &str, context: &str) {
        let lower = description.to_ascii_lowercase();
        let states_rule = lower.contains("all three")
            || lower.contains("all-or-none")
            || lower.contains("all or none")
            || (lower.contains("together")
                && (lower.contains("none")
                    || lower.contains("not at all")
                    || lower.contains("omit")
                    || lower.contains("absent")));
        assert!(
            states_rule,
            "{context}: description must state the all-or-none run header rule: {description:?}"
        );
    }

    fn assert_present_header_parameter(
        param: Option<&serde_json::Value>,
        name: &str,
        required: bool,
        required_terms: &[&str],
        require_all_or_none: bool,
        context: &str,
    ) {
        let param = param.unwrap_or_else(|| panic!("{context}: missing {name}"));
        assert_eq!(param["name"], name, "{context}");
        assert_eq!(
            param["required"], required,
            "{context}: {name} required flag mismatch"
        );
        if !required_terms.is_empty() || require_all_or_none {
            let header_context = format!("{context} {name}");
            let desc = param["description"]
                .as_str()
                .unwrap_or_else(|| panic!("{header_context}: description missing"));
            assert_single_sentence(desc, &header_context);
            for term in required_terms {
                assert!(
                    desc.contains(term),
                    "{header_context}: description must name {term}: {desc:?}"
                );
            }
            if require_all_or_none {
                assert_all_or_none_wording(desc, &header_context);
            }
        }
    }

    fn assert_openapi_statement_row(
        doc: &serde_json::Value,
        doc_label: &str,
        path: &str,
        method: &str,
        expected: ExpectedStatementRow,
    ) {
        let context = format!("{doc_label} {method} {path}");
        let operation = doc["paths"]
            .get(path)
            .and_then(|entry| entry.get(method))
            .unwrap_or_else(|| panic!("{context}: operation missing from OpenAPI"));

        let party = header_parameter(operation, "Registry-Acting-For");
        let actor = header_parameter(operation, "Registry-Acting-For-Actor");
        let run = OPENAPI_RUN_HEADERS
            .iter()
            .map(|name| (*name, header_parameter(operation, name)))
            .collect::<Vec<_>>();

        let expect_party_echo = match expected {
            ExpectedStatementRow::StatementOnly | ExpectedStatementRow::Mixed => {
                let is_statement_only = expected == ExpectedStatementRow::StatementOnly;
                let actor_terms: &[&str] = if is_statement_only {
                    &["request.acting-for-statement-required"]
                } else {
                    &[
                        "request.acting-for-statement-required",
                        "request.acting-for-statement-not-accepted",
                    ]
                };
                assert_present_header_parameter(
                    party,
                    "Registry-Acting-For",
                    is_statement_only,
                    &["request.acting-for-statement-required"],
                    false,
                    &context,
                );
                assert_present_header_parameter(
                    actor,
                    "Registry-Acting-For-Actor",
                    is_statement_only,
                    actor_terms,
                    false,
                    &context,
                );
                for (name, param) in &run {
                    assert_present_header_parameter(
                        *param,
                        name,
                        false,
                        &["request.acting-for-invalid"],
                        true,
                        &context,
                    );
                }
                true
            }
            ExpectedStatementRow::OrdinaryParty | ExpectedStatementRow::ClosedWithOrdinaryParty => {
                assert_present_header_parameter(
                    party,
                    "Registry-Acting-For",
                    false,
                    &[],
                    false,
                    &context,
                );
                assert!(
                    actor.is_none(),
                    "{context}: Registry-Acting-For-Actor must not be advertised"
                );
                for (name, param) in &run {
                    assert!(param.is_none(), "{context}: {name} must not be advertised");
                }
                true
            }
            ExpectedStatementRow::ClosedWithoutParty => {
                assert!(
                    party.is_none(),
                    "{context}: Registry-Acting-For must not be advertised"
                );
                assert!(
                    actor.is_none(),
                    "{context}: Registry-Acting-For-Actor must not be advertised"
                );
                for (name, param) in &run {
                    assert!(param.is_none(), "{context}: {name} must not be advertised");
                }
                false
            }
        };

        let responses = operation["responses"]
            .as_object()
            .unwrap_or_else(|| panic!("{context}: responses missing"));
        let mut saw_success = false;
        for (status, response) in responses {
            let headers = response
                .get("headers")
                .and_then(serde_json::Value::as_object);
            let has_header = |target: &str| {
                headers.is_some_and(|map| {
                    map.keys()
                        .any(|candidate| candidate.eq_ignore_ascii_case(target))
                })
            };
            assert!(
                !has_header("Registry-Acting-For-Actor"),
                "{context} status {status}: must never echo Registry-Acting-For-Actor"
            );
            for name in OPENAPI_RUN_HEADERS {
                assert!(
                    !has_header(name),
                    "{context} status {status}: must never echo {name}"
                );
            }
            if status.starts_with('2') {
                saw_success = true;
                assert_eq!(
                    has_header("Registry-Acting-For"),
                    expect_party_echo,
                    "{context} status {status}: unexpected Registry-Acting-For echo"
                );
            } else {
                assert!(
                    !has_header("Registry-Acting-For"),
                    "{context} status {status}: error response must never echo Registry-Acting-For"
                );
            }
        }
        assert!(saw_success, "{context}: expected at least one 2xx response");
        if operation["x-registry-operation"] == "invoke" {
            let ordinary = matches!(expected, ORD | MIXED | CLOSED_PARTY);
            let check = |status: &str, code: ProblemCode| {
                let content =
                    &operation["responses"][status]["content"]["application/problem+json"];
                let codes = content["schema"]["allOf"][1]["properties"]["code"]["enum"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{context}: missing {status} problem codes"));
                assert_eq!(
                    codes.iter().any(|value| value == code.code()),
                    ordinary,
                    "{context}: {} reachability",
                    code.code()
                );
                assert_eq!(
                    content["examples"].get(code.code()).is_some(),
                    ordinary,
                    "{context}: {} example",
                    code.code()
                );
            };
            // Only ordinary grants can check availability or observe a failed field guard.
            match operation["x-registry-routeKind"].as_str() {
                Some("availability") => {
                    check("403", ProblemCode::ActingForNotHeld);
                    check("503", ProblemCode::RuntimeFieldEncryptionUnavailable);
                }
                Some("invoke") => check("412", ProblemCode::ActionGuardFailed),
                _ => {}
            }
            assert_immediate_action_400_refusals(operation, expected, &context);
        }
    }

    fn assert_immediate_action_400_refusals(
        operation: &serde_json::Value,
        expected: ExpectedStatementRow,
        context: &str,
    ) {
        let route_kind = operation["x-registry-routeKind"]
            .as_str()
            .unwrap_or_else(|| panic!("{context}: missing x-registry-routeKind"));
        let expect_statement_required = matches!(
            expected,
            ExpectedStatementRow::StatementOnly | ExpectedStatementRow::Mixed
        ) && route_kind != "availability";
        let mut expected_codes = vec![
            ProblemCode::AccessProfileAmbiguous,
            ProblemCode::CallContextInvalid,
        ];
        if route_kind == "invoke" {
            expected_codes.push(ProblemCode::IdempotencyKeyInvalid);
        }
        expected_codes.extend([
            ProblemCode::RequestActingForInvalid,
            ProblemCode::RequestActingForNotApplicable,
            ProblemCode::RequestActingForStatementNotAccepted,
        ]);
        if expect_statement_required {
            expected_codes.push(ProblemCode::RequestActingForStatementRequired);
        }
        expected_codes.push(ProblemCode::RequestInvalid);

        let expected_wire_codes = expected_codes
            .iter()
            .map(|code| code.code())
            .collect::<Vec<_>>();
        let content = &operation["responses"]["400"]["content"]["application/problem+json"];
        assert_eq!(
            content["schema"],
            serde_json::json!({
                "allOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {
                        "type": "object",
                        "properties": {
                            "code": {"enum": expected_wire_codes}
                        }
                    }
                ]
            }),
            "{context}: 400 schema must narrow to actual immediate action refusals"
        );
        let examples = content["examples"]
            .as_object()
            .unwrap_or_else(|| panic!("{context}: missing 400 examples"));
        let actual_keys = examples
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let expected_keys = expected_wire_codes
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual_keys, expected_keys, "{context}: 400 examples");
        for unreachable in [
            ProblemCode::CallContextRequired.code(),
            ProblemCode::RequestAccessReasonRequired.code(),
        ] {
            assert!(
                examples.get(unreachable).is_none(),
                "{context}: 400 must omit unreachable {unreachable}"
            );
        }
        if !expect_statement_required {
            assert!(
                examples
                    .get(ProblemCode::RequestActingForStatementRequired.code())
                    .is_none(),
                "{context}: 400 must omit unreachable request.acting-for-statement-required"
            );
        }
        for code in expected_codes {
            let body = &examples[code.code()]["value"];
            assert_eq!(body["status"], 400, "{context}: {}", code.code());
            assert_eq!(body["code"], code.code(), "{context}: {}", code.code());
            assert_eq!(body["title"], code.title(), "{context}: {}", code.code());
            assert_eq!(
                body["detail"],
                code.description(),
                "{context}: {}",
                code.code()
            );
            assert_eq!(body["type"], code.type_uri(), "{context}: {}", code.code());
        }
    }

    fn assert_operation_absent(doc: &serde_json::Value, doc_label: &str, path: &str, method: &str) {
        let present = doc["paths"]
            .get(path)
            .and_then(|entry| entry.get(method))
            .is_some();
        assert!(
            !present,
            "{doc_label} {method} {path}: operation must not be exposed to this caller"
        );
    }

    fn assert_statement_cases(
        doc: &serde_json::Value,
        doc_label: &str,
        cases: &[StatementMatrixRow],
        select: fn(ViewExpectations) -> ExpectedOperation,
    ) {
        for &(method, path, views) in cases {
            match select(views) {
                ExpectedOperation::Present(row) => {
                    assert_openapi_statement_row(doc, doc_label, path, method, row);
                }
                ExpectedOperation::Absent => {
                    assert_operation_absent(doc, doc_label, path, method);
                }
            }
        }
    }

    fn assert_all_statement_cases(
        doc: &serde_json::Value,
        doc_label: &str,
        select: fn(ViewExpectations) -> ExpectedOperation,
    ) {
        assert_statement_cases(doc, doc_label, PRIMARY_STATEMENT_CASES, select);
        assert_statement_cases(doc, doc_label, SECONDARY_STATEMENT_CASES, select);
    }

    fn assert_no_unrelated_profiles(doc: &serde_json::Value, label: &str, forbidden: &[&str]) {
        const SINGLE_PROFILE_POINTERS: [&str; 4] = [
            "/x-registry-accessProfile",
            "/x-registry-defaultAccessProfile",
            "/x-registry-queryProfile/profile",
            "/x-registry-action/access/selectedProfile",
        ];
        const ARRAY_PROFILE_POINTERS: [&str; 2] = [
            "/x-registry-accessProfiles",
            "/x-registry-action/access/accessProfiles",
        ];

        for (path, methods) in doc["paths"].as_object().expect("paths object") {
            for (method, op) in methods.as_object().expect("path methods") {
                let mut seen = Vec::new();
                for pointer in SINGLE_PROFILE_POINTERS {
                    if let Some(profile) = op.pointer(pointer).and_then(|v| v.as_str()) {
                        seen.push(profile);
                    }
                }
                for pointer in ARRAY_PROFILE_POINTERS {
                    if let Some(profiles) = op.pointer(pointer).and_then(|v| v.as_array()) {
                        seen.extend(profiles.iter().filter_map(|v| v.as_str()));
                    }
                }
                if let Some(profiles) = op
                    .get("x-registry-queryProfiles")
                    .and_then(|v| v.as_object())
                {
                    seen.extend(profiles.keys().map(String::as_str));
                }
                if let Some(params) = op.get("parameters").and_then(|v| v.as_array()) {
                    for param in params.iter().filter(|p| p["name"] == "accessProfile") {
                        if let Some(values) =
                            param.pointer("/schema/enum").and_then(|v| v.as_array())
                        {
                            seen.extend(values.iter().filter_map(|v| v.as_str()));
                        }
                        if let Some(value) = param.pointer("/schema/const").and_then(|v| v.as_str())
                        {
                            seen.push(value);
                        }
                    }
                }
                for profile in forbidden {
                    assert!(
                        !seen.contains(profile),
                        "{label} {method} {path}: leaked unrelated profile {profile} in {seen:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn unfiltered_openapi_declares_all_four_statement_rows_across_record_action_proposal_and_closed_routes(
    ) {
        let fixture = openapi_statement_fixture();
        let doc = unfiltered_openapi_json(&fixture.registry);
        assert_statement_cases(&doc, "unfiltered", PRIMARY_STATEMENT_CASES, |views| {
            views.unfiltered
        });
    }

    #[tokio::test]
    async fn caller_filtered_openapi_for_statement_caller_marks_grants_required_and_omits_closed_and_ordinary_routes(
    ) {
        let fixture = openapi_statement_fixture();
        let doc =
            fetch_caller_openapi_json(&fixture.app, &fixture.statement_caller, "statement-caller")
                .await;

        // Statement-only and mixed routes all narrow to Row 1 for a statement-only caller.
        // Closed operations unusable by a statement-only caller and ordinary-only operations
        // must not appear in its caller-filtered document.
        assert_all_statement_cases(&doc, "statement-caller", |views| views.statement);
        assert_no_unrelated_profiles(
            &doc,
            "statement-caller",
            &["household-head", "registrar", "service-ordinary"],
        );
        assert!(
            doc["components"]["schemas"]
                .get("action-file-application-availability-input")
                .is_none(),
            "statement-caller OpenAPI must not expose closed availability schemas"
        );
    }

    #[tokio::test]
    async fn caller_filtered_openapi_for_dual_profile_caller_mixes_unselected_and_narrows_explicit_selection(
    ) {
        let fixture = openapi_statement_fixture();

        // 1. Unselected dual-profile caller: shared routes mix across both admitted profiles,
        // single-profile and closed routes narrow accurately, and no unrelated profile leaks.
        let mixed = fetch_caller_openapi_json(
            &fixture.app,
            &fixture.dual_profile_caller,
            "dual-unselected",
        )
        .await;
        assert_all_statement_cases(&mixed, "dual-unselected", |views| views.dual_unselected);
        for (path, method) in [
            ("/v1/records/benefit-applications/{record_id}", "get"),
            ("/v1/records/benefit-applications:get", "post"),
            (
                "/v1/records/benefit-applications/{record_id}/attachments/shared-doc",
                "get",
            ),
            ("/v1/actions/submit-application", "post"),
            ("/v1/actions/submit-application/target-conditions", "post"),
            ("/v1/proposals/{proposal_id}/submit", "post"),
        ] {
            assert_eq!(
                mixed["paths"][path][method]["x-registry-accessProfiles"],
                serde_json::json!(["coordinator", "service-ordinary"]),
                "dual-unselected {method} {path}: expected only admitted profiles"
            );
        }
        for (path, method, expected_profile) in [
            (
                "/v1/records/benefit-applications/{record_id}/attachments/coord-only",
                "get",
                "coordinator",
            ),
            (
                "/v1/records/benefit-applications/{record_id}/attachments/ordinary-only",
                "get",
                "service-ordinary",
            ),
            (
                "/v1/actions/submit-application/availability",
                "post",
                "service-ordinary",
            ),
            (
                "/v1/records/benefit-applications/ingestion-runs",
                "post",
                "service-ordinary",
            ),
        ] {
            assert_eq!(
                mixed["paths"][path][method]["x-registry-accessProfile"], expected_profile,
                "dual-unselected {method} {path}: expected {expected_profile}"
            );
        }
        assert_no_unrelated_profiles(&mixed, "dual-unselected", &["household-head", "registrar"]);

        // 2. Explicitly selected ordinary profile narrows to ordinary/closed rows only.
        let ordinary = fetch_caller_openapi_json_at(
            &fixture.app,
            "/openapi.json?accessProfile=service-ordinary",
            &fixture.dual_profile_caller,
            "dual-ordinary",
        )
        .await;
        assert_all_statement_cases(&ordinary, "dual-ordinary", |views| views.ordinary);
        assert_no_unrelated_profiles(
            &ordinary,
            "dual-ordinary",
            &["coordinator", "household-head", "registrar"],
        );

        // 3. Explicitly selected stating profile narrows to Row 1 and drops ordinary/closed routes.
        let stating = fetch_caller_openapi_json_at(
            &fixture.app,
            "/openapi.json?accessProfile=coordinator",
            &fixture.dual_profile_caller,
            "dual-stating",
        )
        .await;
        assert_all_statement_cases(&stating, "dual-stating", |views| views.statement);
        assert_no_unrelated_profiles(
            &stating,
            "dual-stating",
            &["service-ordinary", "household-head", "registrar"],
        );
    }

    #[tokio::test]
    async fn caller_filtered_openapi_for_ordinary_caller_keeps_ordinary_and_closed_rows_without_statement_headers(
    ) {
        let fixture = openapi_statement_fixture();
        let doc =
            fetch_caller_openapi_json(&fixture.app, &fixture.ordinary_caller, "ordinary-caller")
                .await;

        // Mixed and ordinary-only routes narrow to Row 3 for an ordinary caller; closed
        // operations reachable by an ordinary caller never advertise actor/run, and
        // statement-only operations must not widen to an ordinary caller.
        assert_all_statement_cases(&doc, "ordinary-caller", |views| views.ordinary);
    }

    #[tokio::test]
    async fn caller_filtered_openapi_does_not_widen_to_callers_missing_statement_or_ordinary_access(
    ) {
        let fixture = openapi_statement_fixture();
        for (label, claims) in &fixture.missing_access_callers {
            let response = fetch_caller_openapi(&fixture.app, claims).await;
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "{label} must be concealed from GET /openapi.json"
            );
            assert_problem(response, StatusCode::NOT_FOUND, "resource.not-found").await;
        }
    }

    #[test]
    fn unfiltered_openapi_covers_batch_get_and_closed_action_availability_on_statement_fixture() {
        let fixture = openapi_statement_fixture();
        let doc = unfiltered_openapi_json(&fixture.registry);
        assert_statement_cases(
            &doc,
            "unfiltered-secondary",
            SECONDARY_STATEMENT_CASES,
            |views| views.unfiltered,
        );
    }

    #[test]
    fn unfiltered_openapi_covers_access_log_and_per_slot_record_attachments() {
        use crate::contract::AccessLogSource;

        let mut project = household_head_project(&["coordinator"]);
        let application = project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "benefit-application")
            .unwrap();
        application.access_log = Some(AccessLogSource {
            subject_field: "programme".to_owned(),
            retention_days: 30,
            trusted_intermediaries: Default::default(),
            exemptions: Default::default(),
        });
        application.attachments = vec![
            internal_pdf_slot("coord-only"),
            internal_pdf_slot("shared-doc"),
            internal_pdf_slot("ordinary-only"),
        ];

        // Add a second record type with accessLog reachable only by the stating profile.
        let mut stated_only = application.clone();
        stated_only.id = "stated-note".to_owned();
        stated_only.route = "stated-notes".to_owned();
        stated_only.attachments = vec![internal_pdf_slot("note-file")];
        project.entities.push(stated_only);

        let head_index = project
            .access_profiles
            .iter()
            .position(|profile| profile.id == "household-head")
            .unwrap();
        let mut coordinator = coordinator_profile_from(&project.access_profiles[head_index]);
        let head_application = project.access_profiles[head_index]
            .permissions
            .entities
            .iter_mut()
            .find(|grant| grant.entity == "benefit-application")
            .unwrap();
        head_application.readable_attachments = owned_items(&["shared-doc", "ordinary-only"]);

        restrict_coordinator_to_application_read(&mut coordinator);
        coordinator.permissions.entities[0].readable_attachments =
            owned_items(&["coord-only", "shared-doc"]);
        let mut coord_note = coordinator.permissions.entities[0].clone();
        coord_note.entity = "stated-note".to_owned();
        coord_note.readable_attachments = owned_items(&["note-file"]);
        coordinator.permissions.entities.push(coord_note);
        coordinator.permissions.actions.clear();
        coordinator.permissions.proposals.clear();
        project.access_profiles.push(coordinator);

        let doc = compile_unfiltered_openapi(&project, "secondary Record OpenAPI fixture");
        for (path, method, expected) in [
            // Mixed entity: access-log is Mixed, attachments follow per-slot reaching profiles.
            (
                "/v1/records/benefit-applications/{record_id}/access-log",
                "get",
                MIXED,
            ),
            (
                "/v1/records/benefit-applications/{record_id}/attachments/coord-only",
                "get",
                STMT,
            ),
            (
                "/v1/records/benefit-applications/{record_id}/attachments/shared-doc",
                "get",
                MIXED,
            ),
            (
                "/v1/records/benefit-applications/{record_id}/attachments/ordinary-only",
                "get",
                CLOSED,
            ),
            // Ordinary-only membership-bounded batch-get stays as today (no party/actor/run headers).
            ("/v1/records/households:get", "post", CLOSED),
            // Statement-only entity: batch-get, access-log, and attachment are StatementOnly.
            ("/v1/records/stated-notes:get", "post", STMT),
            (
                "/v1/records/stated-notes/{record_id}/access-log",
                "get",
                STMT,
            ),
            (
                "/v1/records/stated-notes/{record_id}/attachments/note-file",
                "get",
                STMT,
            ),
        ] {
            assert_openapi_statement_row(
                &doc,
                "unfiltered-secondary-record",
                path,
                method,
                expected,
            );
        }
    }

    #[test]
    fn unfiltered_openapi_aggregates_proposal_headers_per_route_without_cross_action_profile_leakage(
    ) {
        use crate::model::ProposalOperation;

        let mut project = household_head_project(&["coordinator"]);
        let mut second_action = project.actions[0].clone();
        second_action.id = "second-application".to_owned();
        project.actions.push(second_action);

        let head_index = project
            .access_profiles
            .iter()
            .position(|profile| profile.id == "household-head")
            .unwrap();
        let mut coordinator = coordinator_profile_from(&project.access_profiles[head_index]);

        // household-head holds membership-bounded Get on propose-application,
        // and an UNBOUNDED ordinary Cancel and Submit on second-application (must not leak
        // membership onto /v1/proposals/{proposal_id}/cancel).
        let head = &mut project.access_profiles[head_index];
        let mut second_start = head.permissions.actions[0].clone();
        second_start.action = "second-application".to_owned();
        for target in &mut second_start.targets {
            target.row_boundaries.clear();
            target.membership_row_boundaries.clear();
        }
        head.permissions.actions.push(second_start);
        let mut unbounded_second = head.permissions.proposals[0].clone();
        unbounded_second.action = "second-application".to_owned();
        unbounded_second.operations = [ProposalOperation::Cancel, ProposalOperation::Submit]
            .into_iter()
            .collect();
        unbounded_second.party = None;
        unbounded_second.readable_inputs.clear();
        for target in &mut unbounded_second.targets {
            target.row_boundaries.clear();
            target.membership_row_boundaries.clear();
        }
        head.permissions.proposals[0].operations = [ProposalOperation::Get].into_iter().collect();
        head.permissions.proposals.push(unbounded_second);

        // coordinator holds stating Submit and Apply on propose-application only:
        // shared /v1/proposals/{proposal_id}/submit must mix with household-head's
        // unbounded ordinary Submit on second-application.
        restrict_coordinator_to_application_read(&mut coordinator);
        let filing = acting_for_source("filing");
        coordinator.permissions.actions[0].acting_for = filing.clone();
        coordinator.permissions.proposals[0].operations =
            [ProposalOperation::Submit, ProposalOperation::Apply]
                .into_iter()
                .collect();
        coordinator.permissions.proposals[0].readable_inputs.clear();
        coordinator.permissions.proposals[0].acting_for = filing;
        project.access_profiles.push(coordinator);

        let doc = compile_unfiltered_openapi(&project, "cross-action Proposal OpenAPI fixture");
        for (path, method, expected) in [
            // Only household-head's membership-bounded Get reaches GET /v1/proposals/{proposal_id}.
            ("/v1/proposals/{proposal_id}", "get", ORD),
            // Only household-head's UNBOUNDED Cancel on second-application reaches cancel:
            // membership on propose-application must NOT leak onto cancel.
            ("/v1/proposals/{proposal_id}/cancel", "post", CLOSED),
            // Stating Submit on propose-application + unbounded ordinary Submit on second-application -> Mixed.
            ("/v1/proposals/{proposal_id}/submit", "post", MIXED),
            // Only coordinator's stating Apply reaches apply -> StatementOnly.
            ("/v1/proposals/{proposal_id}/apply", "post", STMT),
        ] {
            assert_openapi_statement_row(
                &doc,
                "unfiltered-proposal-cross-action",
                path,
                method,
                expected,
            );
        }
    }
}
