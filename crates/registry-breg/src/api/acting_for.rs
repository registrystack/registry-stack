// SPDX-License-Identifier: Apache-2.0

//! HTTP admission helpers for `Registry-Acting-For` and the
//! `GET /v1/acting-for/parties` handler.

use std::sync::Arc;

use axum::extract::{Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use registry_platform_authcommon::FailedCheck;
use registry_platform_oidc::ActorKind;
use uuid::Uuid;

use crate::acting_for::{
    check_acting_for_applicable, parse_acting_for_header, ActingForHeaderError,
};
use crate::contract::{ActorKindSource, FieldTypeSource};
use crate::correlation::RequestCorrelation;
use crate::model::{CompiledActionExecution, CompiledMembershipBoundary, CompiledRegistry};
use crate::problem::ProblemCode;

use super::{
    fixed_problem, invalid_query, invalid_query_at, profile_not_authorized, refusal_problem,
    unavailable, ActingForPartiesRequest, ActingForSourceQuery, Authenticated, AuthorizedSurface,
    HttpService, ReadServiceError, RecordReadRefusal, VerifiedRequestClaims,
};

const DEFAULT_PARTIES_LIMIT: u16 = 50;
const MAX_PARTIES_LIMIT: u16 = 200;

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
    let party = match parse_acting_for_header(headers) {
        Ok(Some(party)) => party,
        Ok(None) => return Ok(()),
        Err(ActingForHeaderError::Invalid) => return Err(ActingForBindingError::Invalid),
    };
    let boundaries =
        crate::membership::boundaries(surface.entity, surface.context.selected_profile());
    if check_acting_for_applicable(registry, boundaries, claims.actor_subject().is_some()).is_err()
    {
        return Err(ActingForBindingError::NotApplicable(party));
    }
    surface.context = surface.context.clone().with_acting_for(Some(party));
    Ok(())
}

pub(super) fn parse_and_check_target_acting_for<'a>(
    registry: &CompiledRegistry,
    boundaries: impl IntoIterator<Item = &'a CompiledMembershipBoundary>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, ActingForBindingError> {
    let party = match parse_acting_for_header(headers) {
        Ok(Some(party)) => party,
        Ok(None) => return Ok(None),
        Err(ActingForHeaderError::Invalid) => return Err(ActingForBindingError::Invalid),
    };
    if check_acting_for_applicable(registry, boundaries, claims.actor_subject().is_some()).is_err()
    {
        return Err(ActingForBindingError::NotApplicable(party));
    }
    Ok(Some(party))
}

pub(super) async fn list_parties(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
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
    if matches!(
        claims.actor_kind(),
        Some(ActorKind::Agent | ActorKind::Service)
    ) {
        return audited_parties_refusal(
            &service,
            &claims,
            None,
            profile_not_authorized(FailedCheck::ActorKind),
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
        Ok(page) => match serde_json::to_vec(&page) {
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
        Err(ReadServiceError::CursorInvalid) => super::cursor_invalid(),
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

fn parse_parties_query(raw: Option<&str>) -> Result<(u16, Option<String>), Option<&'static str>> {
    let mut limit: Option<u16> = None;
    let mut cursor: Option<String> = None;
    let Some(raw) = raw.filter(|value| !value.is_empty()) else {
        return Ok((DEFAULT_PARTIES_LIMIT, None));
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            return Err(None);
        }
        let (key, value) = pair.split_once('=').ok_or(None)?;
        let key = percent_decode(key).ok_or(None)?;
        let value = percent_decode(value).ok_or(None)?;
        match key.as_str() {
            "limit" => {
                if limit.is_some() {
                    return Err(Some("limit"));
                }
                let parsed: u16 = value.parse().map_err(|_| Some("limit"))?;
                if parsed == 0 || parsed > MAX_PARTIES_LIMIT || parsed.to_string() != value {
                    return Err(Some("limit"));
                }
                limit = Some(parsed);
            }
            "cursor" => {
                if cursor.is_some()
                    || value.is_empty()
                    || value.len() > crate::query::MAX_CURSOR_TOKEN_BYTES
                {
                    return Err(Some("cursor"));
                }
                cursor = Some(value);
            }
            _ => return Err(None),
        }
    }
    Ok((limit.unwrap_or(DEFAULT_PARTIES_LIMIT), cursor))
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
                    && profile_admits_person_claims(registry, profile_id, claims)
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

fn profile_admits_person_claims(
    registry: &CompiledRegistry,
    profile_id: &str,
    claims: &VerifiedRequestClaims,
) -> bool {
    for entity in registry.entities().values() {
        if let Some(profile) = entity.access_profiles.get(profile_id) {
            return matches_person_profile_requirements(
                Some(profile.principal_claim.as_str()),
                &profile.required_scopes,
                &profile.required_purposes,
                profile.actor_kind,
                &profile.requester_clients,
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
            return matches_person_profile_requirements(
                grant.principal_claim.as_deref(),
                &grant.required_scopes,
                &grant.required_purposes,
                grant.actor_kind,
                &grant.requester_clients,
                claims,
            );
        }
        if let CompiledActionExecution::Proposal { proposal } = &action.execution {
            if let Some(grant) = proposal
                .permissions
                .iter()
                .find(|grant| grant.profile_id == profile_id)
            {
                return matches_person_profile_requirements(
                    grant.principal_claim.as_deref(),
                    &grant.required_scopes,
                    &grant.required_purposes,
                    grant.actor_kind,
                    &grant.requester_clients,
                    claims,
                );
            }
        }
    }
    false
}

fn matches_person_profile_requirements(
    principal_claim: Option<&str>,
    required_scopes: &std::collections::BTreeSet<String>,
    required_purposes: &std::collections::BTreeSet<String>,
    actor_kind: Option<ActorKindSource>,
    requester_clients: &std::collections::BTreeSet<String>,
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
    match actor_kind {
        Some(ActorKindSource::Human) => {
            if claims.actor_kind() != Some(ActorKind::Human) {
                return false;
            }
        }
        Some(ActorKindSource::Agent | ActorKindSource::Service) => return false,
        None => {}
    }
    if !requester_clients.is_empty()
        && !claims
            .requester_client()
            .is_some_and(|client| requester_clients.contains(client))
    {
        return false;
    }
    true
}
