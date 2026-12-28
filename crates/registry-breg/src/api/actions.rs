// SPDX-License-Identifier: Apache-2.0
//! Admission for compiled immediate actions. Ordinary GET authority additionally
//! bounds the state disclosed by an advisory availability read.

pub(in crate::api) mod availability;

#[cfg(test)]
#[path = "tests/immediate_action_tests.rs"]
mod tests;

use super::*;
use crate::data::{validate_field_value, FieldValue};
use crate::model::{
    ActionRouteKind, CompiledAction, CompiledActionPermission, CompiledActionRoute,
};
use crate::mutation::ActionIntent;

pub(super) struct AuthorizedActionSurface<'a> {
    pub route: &'a CompiledActionRoute,
    pub action: &'a CompiledAction,
    pub grant: &'a CompiledActionPermission,
    pub context: AuthorizedActionContext,
    pub admitted_profiles: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ActionAdmissionError {
    Refused(FailedCheck),
    Ambiguous(Vec<String>),
}

pub(super) fn visible_actions<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Vec<AuthorizedActionSurface<'a>> {
    service
        .registry
        .actions()
        .routes
        .iter()
        .filter_map(|route| {
            let check_grant = if route.kind == ActionRouteKind::Availability {
                ordinary_action_grant
            } else {
                valid_action_grant
            };
            authorize_action_mode(service, route, claims, options, true, check_grant).ok()
        })
        .collect()
}

fn discover_actions<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    check_grant: fn(&CompiledActionPermission) -> bool,
) -> Vec<AuthorizedActionSurface<'a>> {
    service
        .registry
        .actions()
        .routes
        .iter()
        .filter_map(|route| {
            authorize_action_mode(service, route, claims, options, true, check_grant).ok()
        })
        .collect()
}

pub(super) fn append_openapi(
    surfaces: &[AuthorizedActionSurface<'_>],
    entities: &BTreeMap<String, CompiledEntity>,
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    use crate::artifacts::*;
    for surface in surfaces {
        let action = surface.action;
        let access_profiles = OpenApiAccessProfiles::for_caller(
            surface.context.selected_profile(),
            &surface.admitted_profiles,
        );
        let methods = paths
            .entry(surface.route.path.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        methods.insert(
            "post".to_owned(),
            openapi_action_operation(surface.route, action, entities, access_profiles),
        );
        match surface.route.kind {
            ActionRouteKind::Invoke => {
                schemas.insert(
                    openapi_action_input_schema_id(&action.id),
                    openapi_action_input_schema(action),
                );
                let response_schema = if surface.admitted_profiles.len() <= 1 {
                    openapi_action_response_schema(
                        action,
                        entities,
                        Some(surface.context.result_effects()),
                    )
                } else {
                    let results = action
                        .permissions
                        .iter()
                        .filter(|grant| {
                            grant.operations.contains(&surface.route.operation)
                                && surface
                                    .admitted_profiles
                                    .iter()
                                    .any(|profile| profile == &grant.profile_id)
                        })
                        .flat_map(|grant| grant.results.iter().cloned())
                        .collect::<BTreeSet<_>>();
                    openapi_action_response_schema(action, entities, Some(&results))
                };
                schemas.insert(
                    openapi_action_response_schema_id(&action.id),
                    response_schema,
                );
            }
            ActionRouteKind::Availability => {
                schemas.insert(
                    openapi_action_availability_request_schema_id(&action.id),
                    openapi_action_availability_request_schema(action),
                );
                schemas.insert(
                    openapi_action_availability_response_schema_id(&action.id),
                    openapi_action_availability_response_schema(action),
                );
            }
            ActionRouteKind::TargetConditions => {
                schemas.insert(
                    openapi_action_condition_request_schema_id(&action.id),
                    openapi_action_condition_request_schema(action),
                );
                schemas.insert(
                    openapi_action_condition_response_schema_id(&action.id),
                    openapi_action_condition_response_schema(action),
                );
            }
        }
    }
}

/// The Actions the caller may start or invoke, each with the earlier register
/// revisions the selected profile may continue a prepared call from. The error
/// says that those revisions could not be read: without them a caller would
/// hold a call that may go on.
pub(super) async fn metadata(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Result<Vec<Value>, crate::postgres::RegistryTransactionError> {
    let surfaces = discover_actions(service, claims, options, valid_action_grant)
        .into_iter()
        .filter(|surface| surface.route.kind == ActionRouteKind::Invoke)
        .collect::<Vec<_>>();
    let Some(mutations) = service.mutations.as_ref().filter(|_| !surfaces.is_empty()) else {
        return Ok(Vec::new());
    };
    let continuations = mutations.action_continuations().await?;
    Ok(surfaces
        .into_iter()
        .map(|surface| {
            let profile = surface.context.selected_profile();
            let mut entry = crate::artifacts::public_action_metadata_entry(
                surface.action,
                service.registry.entities(),
                Some(profile),
            );
            if let Some(object) = entry.as_object_mut() {
                object.insert(
                    "accessProfiles".to_owned(),
                    json!(surface.admitted_profiles),
                );
                if let Some(earlier) = continuations.of(&surface.action.id, profile) {
                    object.insert("continuesFrom".to_owned(), json!(earlier));
                }
            }
            entry
        })
        .collect())
}

/// The Proposal Actions that perform `operation` on this Record type and that
/// the caller may start, through any of their profiles and not only the one
/// that selected the write. They come from the discovery behind [`metadata`],
/// so the list names no Action the caller's own metadata omits, and no Record
/// is read to build it.
///
/// The list can tell the caller that an Action changes this Record type when
/// `resultEffects` in the metadata does not. A grant's `results` limit the
/// effects a start reports, and its `targets` cover every Record type the
/// Action changes. That disclosure is accepted, because the caller holds both
/// the write grant and the start grant.
pub(super) fn startable_for(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    entity_id: &str,
    operation: Operation,
) -> Vec<String> {
    let options = QueryOptions::default();
    let mut actions = discover_actions(service, claims, &options, valid_action_grant)
        .into_iter()
        .filter(|surface| {
            surface.route.kind == ActionRouteKind::Invoke
                && surface.action.execution.is_proposal()
                && surface.action.effects.iter().any(|effect| {
                    effect.target.entity_id == entity_id && effect.operation == operation
                })
        })
        .map(|surface| surface.action.id.clone())
        .collect::<Vec<_>>();
    actions.sort_unstable();
    actions
}

fn ordinary_action_grant(grant: &CompiledActionPermission) -> bool {
    grant.acting_for.is_none()
}

pub(super) fn valid_action_grant(grant: &CompiledActionPermission) -> bool {
    grant.acting_for.is_none()
        || (grant.actor_kind == Some(crate::contract::ActorKindSource::Service)
            && !grant.requester_clients.is_empty())
}

#[cfg(test)]
fn authorize_action<'a>(
    service: &'a HttpService,
    route: &'a CompiledActionRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Option<AuthorizedActionSurface<'a>> {
    authorize_action_checked(service, route, claims, options).ok()
}

/// The admission of one Action route. The refusal names the first check that
/// failed, for the operator only; multiple admitting profiles without a default
/// return [`ActionAdmissionError::Ambiguous`].
fn authorize_action_checked<'a>(
    service: &'a HttpService,
    route: &'a CompiledActionRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Result<AuthorizedActionSurface<'a>, ActionAdmissionError> {
    authorize_action_mode(
        service,
        route,
        claims,
        options,
        false,
        ordinary_action_grant,
    )
}

fn authorize_action_mode<'a>(
    service: &'a HttpService,
    route: &'a CompiledActionRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    discovery: bool,
    check_grant: fn(&CompiledActionPermission) -> bool,
) -> Result<AuthorizedActionSurface<'a>, ActionAdmissionError> {
    if service.mutations.is_none() {
        return Err(ActionAdmissionError::Refused(FailedCheck::Visibility));
    }
    let inventory = service.registry.actions();
    // A caller cannot construct an alternate path, operation or action under a
    // valid route identifier. Discovery and dispatch use this same inventory.
    if !inventory.routes.contains(route)
        || !matches!(route.operation, Operation::Invoke | Operation::Start)
    {
        return Err(ActionAdmissionError::Refused(FailedCheck::Operation));
    }
    let access = inventory
        .access
        .iter()
        .find(|entry| {
            entry.route_id == route.id
                && entry.action_id == route.action_id
                && entry.operation == route.operation
        })
        .ok_or(ActionAdmissionError::Refused(FailedCheck::AccessProfile))?;
    let action = inventory
        .actions
        .iter()
        .find(|action| action.id == route.action_id)
        .ok_or(ActionAdmissionError::Refused(FailedCheck::Operation))?;
    let mut candidates = route
        .access_profiles
        .iter()
        .filter(|id| access.profile_ids.contains(id.as_str()) && claims.reaches_profile(id))
        .map(String::as_str)
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();

    let try_profile = |selected: &str| -> Result<AuthorizedActionSurface<'a>, FailedCheck> {
        if route.operation == Operation::Start {
            proposals::check_candidate(
                &service.registry,
                action,
                claims,
                selected,
                crate::postgres::ProposalAuthorityOperation::Start,
            )?;
        } else if claims.grant().is_none()
            && (claims.actor_subject().is_some()
                || claims.actor_kind() == Some(registry_platform_oidc::ActorKind::Agent))
        {
            return Err(FailedCheck::TaskGrantMissing);
        }
        let grant = action
            .permissions
            .iter()
            .find(|grant| grant.profile_id == selected)
            .ok_or(FailedCheck::AccessProfile)?;
        if !check_grant(grant) {
            return Err(FailedCheck::AccessProfile);
        }
        if !grant.operations.contains(&route.operation) {
            return Err(FailedCheck::Operation);
        }
        if grant.principal_claim.as_deref() != claims.principal_claim() {
            return Err(FailedCheck::TokenClaims);
        }
        if !grant
            .required_scopes
            .iter()
            .all(|scope| claims.has_scope(scope))
        {
            claims.declare_scope_refusal(&grant.required_scopes, Some(&grant.profile_id));
            return Err(FailedCheck::Scope);
        }
        if !grant.required_purposes.is_empty()
            && !claims
                .purpose()
                .is_some_and(|purpose| grant.required_purposes.contains(purpose))
        {
            return Err(FailedCheck::Purpose);
        }
        if let Some(expected) = grant.actor_kind {
            let actual = claims.actor_kind().ok_or(FailedCheck::ActorKind)?;
            if !matches!(
                (expected, actual),
                (
                    crate::contract::ActorKindSource::Human,
                    registry_platform_oidc::ActorKind::Human
                ) | (
                    crate::contract::ActorKindSource::Agent,
                    registry_platform_oidc::ActorKind::Agent
                ) | (
                    crate::contract::ActorKindSource::Service,
                    registry_platform_oidc::ActorKind::Service
                )
            ) {
                return Err(FailedCheck::ActorKind);
            }
            if route.operation == Operation::Invoke
                && expected == crate::contract::ActorKindSource::Agent
                && claims.actor_subject().is_none()
                && claims.grant().is_none()
            {
                return Err(FailedCheck::TaskGrantMissing);
            }
        }
        // A delegated token acts for its principal; only a grant written for
        // agents may admit it, never one that accepts every kind.
        if claims.actor_subject().is_some()
            && grant.actor_kind != Some(crate::contract::ActorKindSource::Agent)
        {
            return Err(FailedCheck::Delegation);
        }
        if !grant.requester_clients.is_empty()
            && !claims
                .requester_client()
                .is_some_and(|client| grant.requester_clients.contains(client))
        {
            return Err(FailedCheck::RequesterClient);
        }
        let principal = claims.principal().ok_or(FailedCheck::TokenClaims)?;
        let task_grant = if route.operation == Operation::Invoke {
            action_task_grant_binding(action, grant, claims)?
        } else {
            None
        };
        let target_authority = grant
            .targets
            .iter()
            .map(|target| {
                Some((
                    target.entity_id.clone(),
                    verified_row_boundaries_from_sources(&target.row_boundaries, claims)?,
                ))
            })
            .collect::<Option<BTreeMap<_, _>>>()
            .ok_or(FailedCheck::RowBoundary)?;
        Ok(AuthorizedActionSurface {
            route,
            action,
            grant,
            context: AuthorizedActionContext::new(
                action.id.clone(),
                principal.to_owned(),
                claims.purpose().map(str::to_owned),
                selected.to_owned(),
                target_authority,
                grant.results.clone(),
            )
            .with_target_memberships(
                grant
                    .entity_target_locks()
                    .filter(|target| !target.membership_boundaries.is_empty())
                    .map(|target| {
                        (
                            target.entity_id.clone(),
                            target.membership_boundaries.clone(),
                        )
                    })
                    .collect(),
            )
            .with_audit_context(claims)
            .with_task_grant(task_grant),
            admitted_profiles: vec![selected.to_owned()],
        })
    };

    if let Some(selected) = options.access_profile().map(String::as_str) {
        if !candidates.contains(&selected) {
            return Err(ActionAdmissionError::Refused(FailedCheck::AccessProfile));
        }
        return try_profile(selected).map_err(ActionAdmissionError::Refused);
    }

    let mut admitted = Vec::new();
    let mut default_refusal = None;
    let mut first_refusal = None;
    for &candidate in &candidates {
        match try_profile(candidate) {
            Ok(surface) => admitted.push(surface),
            Err(check) => {
                if access.default_profile_id.as_deref() == Some(candidate) {
                    default_refusal = Some((candidate, check));
                }
                if first_refusal.is_none() {
                    first_refusal = Some((candidate, check));
                }
            }
        }
    }
    if admitted.is_empty() {
        let (chosen_id, check) = default_refusal
            .or(first_refusal)
            .map(|(id, c)| (Some(id), c))
            .unwrap_or((None, FailedCheck::AccessProfile));
        if check == FailedCheck::Scope {
            if let Some(grant) = chosen_id.and_then(|id| {
                action
                    .permissions
                    .iter()
                    .find(|grant| grant.profile_id == id)
            }) {
                claims.declare_scope_refusal(&grant.required_scopes, Some(&grant.profile_id));
            }
        } else {
            claims.clear_declared_scope();
        }
        return Err(ActionAdmissionError::Refused(check));
    }
    claims.clear_declared_scope();
    let admitted_ids = admitted
        .iter()
        .map(|surface| surface.context.selected_profile().to_owned())
        .collect::<Vec<_>>();
    if admitted.len() == 1 {
        let mut surface = admitted.remove(0);
        surface.admitted_profiles = admitted_ids;
        return Ok(surface);
    }
    if let Some(default_id) = access.default_profile_id.as_deref() {
        if let Some(position) = admitted
            .iter()
            .position(|surface| surface.context.selected_profile() == default_id)
        {
            let mut surface = admitted.remove(position);
            surface.admitted_profiles = admitted_ids;
            return Ok(surface);
        }
    }
    if discovery {
        let mut surface = admitted.remove(0);
        surface.admitted_profiles = admitted_ids;
        return Ok(surface);
    }
    Err(ActionAdmissionError::Ambiguous(admitted_ids))
}

fn action_task_grant_binding(
    action: &CompiledAction,
    permission: &crate::model::CompiledActionPermission,
    claims: &VerifiedRequestClaims,
) -> Result<Option<crate::task_grant::TaskGrantBinding>, FailedCheck> {
    match (&permission.task_grant, claims.grant()) {
        (None, None) => Ok(None),
        (Some(source), Some(grant)) => {
            if permission.actor_kind != Some(crate::contract::ActorKindSource::Agent) {
                return Err(FailedCheck::ActorKind);
            }
            if !grant
                .bounds()
                .breg_permissions()
                .is_some_and(|permissions| {
                    permissions.iter().any(|bound| {
                        bound.collection() == format!("action:{}", action.id)
                            && bound
                                .operations()
                                .iter()
                                .any(|operation| operation == "invoke")
                    })
                })
            {
                return Err(FailedCheck::TaskGrantScope);
            }
            bind_task_grant(&source.source_issuer, claims)
                .map(Some)
                .map_err(|refusal| refusal.check)
        }
        (Some(_), None) => Err(FailedCheck::TaskGrantMissing),
        (None, Some(_)) => Err(FailedCheck::TaskGrantScope),
    }
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
pub(super) async fn dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledActionRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let (options, valid_options) = match QueryOptions::parse(raw_query.as_deref(), false) {
        Ok(options) => (options, true),
        Err(_) => (QueryOptions::default(), false),
    };
    let refusal = async |fitted: Option<&AuthorizedActionContext>, acting_for, response| {
        let (selected_access_profile, context) = match fitted {
            Some(context) => (
                Some(context.selected_profile()),
                context.audit_context().cloned(),
            ),
            None => (
                requested_action_profile(&route, &options),
                crate::audit::RequestAuditContext::from_claims(&claims),
            ),
        };
        match mutations
            .record_action_refusal(
                &route.action_id,
                crate::audit::HttpRefusalAudit {
                    refusal_reason: None,
                    context,
                    method: route.method.into(),
                    operation_id: &route.id,
                    target_record: None,
                    action_id: None,
                    principal: claims.principal(),
                    caller_issuer: claims.caller_issuer(),
                    selected_access_profile,
                    purpose_present: claims.purpose().is_some(),
                    acting_for,
                    correlation: &correlation,
                },
            )
            .await
        {
            Ok(()) => response,
            Err(_) => mutation_problem(MutationError::Unavailable),
        }
    };
    if !valid_options {
        return refusal(None, None, concealed(FailedCheck::Visibility)).await;
    }
    let admission = match route.kind {
        ActionRouteKind::Availability => {
            authorize_action_checked(&service, &route, &claims, &options)
        }
        ActionRouteKind::Invoke | ActionRouteKind::TargetConditions => authorize_action_mode(
            &service,
            &route,
            &claims,
            &options,
            false,
            valid_action_grant,
        ),
    };
    let mut surface = match admission {
        Ok(surface) => surface,
        Err(ActionAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(ActionAdmissionError::Refused(check)) => {
            return refusal(None, None, profile_not_authorized(check)).await;
        }
    };
    if let Err(error) =
        acting_for::bind_action_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        return refusal(
            Some(&surface.context),
            acting_for::acting_for_binding_party(&error),
            acting_for::acting_for_binding_problem(&error),
        )
        .await;
    }
    let reason_missing = surface.grant.require_access_reason
        && match crate::subject_access_log::WriteAttribution::of_action(
            &claims,
            surface.context.principal(),
            surface.context.purpose(),
            &headers,
        ) {
            Ok(attribution) => {
                surface.context.bind_write_attribution(attribution);
                false
            }
            Err(()) => true,
        };
    let refusal = |response| {
        refusal(
            Some(&surface.context),
            surface.context.acting_for(),
            response,
        )
    };
    if !single_content_type(&headers, "application/json") {
        return refusal(unsupported_media_type()).await;
    }
    if reason_missing {
        return refusal(fixed_problem(ProblemCode::RequestAccessReasonRequired)).await;
    }
    let idempotency_key = if route.kind == ActionRouteKind::Invoke {
        match required_idempotency_key(&headers) {
            Ok(key) => Some(key),
            Err(response) => return refusal(response).await,
        }
    } else {
        None
    };
    let maximum = maximum_action_body_bytes(surface.action, route.kind);
    // Reserve only the bytes of the closed wrapper around a maximum-sized
    // command. The ordinary invocation retains its previous bound.
    let allowance = if surface.action.supports_receipt_lookup(route.kind) {
        br#"{"observeReceipt":}"#.len()
    } else {
        0
    };
    let body = match read_action_body(body, maximum + allowance).await {
        Ok(body) => body,
        // Files are what make a body on a route that takes them this large.
        Err(ActionBodyError::TooLarge) if takes_files(surface.action, route.kind) => {
            return refusal(fixed_problem(ProblemCode::AttachmentTooLarge)).await;
        }
        Err(_) => return refusal(invalid_request()).await,
    };
    let parsed = match parse_body(&service.registry, surface.action, route.kind, &body) {
        Ok(parsed) if !parsed.lookup_receipt && body.len() > maximum => {
            return refusal(invalid_request()).await
        }
        Ok(parsed) => parsed,
        Err(error) => return refusal(invalid_action_request(error)).await,
    };
    let body_bytes = body.len();
    drop(body);
    match route.kind {
        ActionRouteKind::Availability => {
            match availability::observe(
                &service,
                &surface,
                &claims,
                &headers,
                &parsed.input,
                parsed
                    .target_input
                    .as_deref()
                    .expect("availability target was validated"),
                &correlation,
                correlation.request_instant(),
            )
            .await
            {
                Ok(result) => {
                    match HeldReadResponse::from_json(&json!({"availability": result.value()})) {
                        Ok(response) => exact_non_record_no_store(response),
                        Err(_) => unavailable(),
                    }
                }
                Err(response) => refusal(response).await,
            }
        }
        ActionRouteKind::Invoke => {
            if let Err(error) =
                crate::mutation::validate_action_attachments(surface.action, &parsed.attachments)
            {
                return refusal(mutation_problem(error)).await;
            }
            // Retain the bounded validated inputs for a disclosure-safe re-read
            // only after a field guard has refused and the transaction rolled back.
            let observed_input = parsed.input.clone();
            let intent = if parsed.lookup_receipt {
                ActionIntent::LookupReceipt
            } else {
                ActionIntent::Invoke
            };
            let outcome = mutations
                .invoke_or_lookup_action(
                    ImmediateActionInput {
                        route_id: &route.id,
                        action_id: &surface.action.id,
                        idempotency_key: idempotency_key.expect("invoke admission requires a key"),
                        context: &surface.context,
                        input: parsed.input,
                        preconditions: parsed.preconditions,
                        attachments: parsed.attachments,
                        body_bytes,
                        correlation: &correlation,
                    },
                    intent,
                )
                .await;
            match outcome {
                Ok(outcome) => {
                    let mut response = exact_mutation(
                        outcome.response(),
                        None,
                        "",
                        service.field_encryption.as_deref(),
                    );
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                }
                // Keep the original lookupReceipt contract. Only the explicit
                // observation shape can distinguish absence from conflicts.
                Err(MutationError::ActionReceiptAbsent) if !parsed.observe_receipt => {
                    refusal(mutation_problem(MutationError::Conflict)).await
                }
                Err(MutationError::FieldGuardFailed { input }) => {
                    let observation_correlation = correlation.read_item();
                    match availability::observe(
                        &service,
                        &surface,
                        &claims,
                        &headers,
                        &observed_input,
                        &input,
                        &observation_correlation,
                        correlation.request_instant(),
                    )
                    .await
                    {
                        Ok(result)
                            if result.available == Some(false)
                                && result.reason
                                    == Some(
                                        availability::AvailabilityReason::GuardNotSatisfied,
                                    ) =>
                        {
                            crate::correlation::note_refusal(
                                crate::correlation::action_guard_failure_response(
                                    result.code,
                                    result.label,
                                ),
                                FailedCheck::ActionGuard,
                            )
                        }
                        // Visibility and the record may have changed since rollback.
                        // Never turn the private cause into an existence oracle:
                        // count the guard refusal for the operator, and return the
                        // bare generic 412 with no response RefusalNote so
                        // development posture cannot distinguish it from an
                        // unknown target.
                        _ => {
                            crate::correlation::record_refusal_check(
                                FailedCheck::ActionGuard,
                                &correlation,
                            );
                            precondition_failed()
                        }
                    }
                }
                Err(MutationError::MembershipPreconditionFailed) => {
                    membership_precondition_problem(&correlation)
                }
                Err(error) => mutation_problem(error),
            }
        }
        ActionRouteKind::TargetConditions => {
            match mutations
                .action_target_conditions(ActionTargetConditionsInput {
                    route_id: &route.id,
                    action_id: &surface.action.id,
                    context: &surface.context,
                    input: parsed.input,
                    correlation: &correlation,
                })
                .await
            {
                Ok(response) => exact_non_record_no_store(response),
                Err(crate::mutation::MutationError::PreconditionFailed) => {
                    concealed(FailedCheck::RowBoundary)
                }
                Err(MutationError::MembershipPreconditionFailed) => {
                    concealed(FailedCheck::Membership)
                }
                Err(error) => mutation_problem(error),
            }
        }
    }
}

fn requested_action_profile<'a>(
    route: &'a CompiledActionRoute,
    options: &'a QueryOptions,
) -> Option<&'a str> {
    // Only a profile the compiled action route grants may reach the journal, so
    // an unknown caller-supplied value is recorded as absent.
    match options.access_profile() {
        Some(profile) => route
            .access_profiles
            .iter()
            .any(|candidate| candidate == profile)
            .then_some(profile.as_str()),
        None => route.default_access_profile.as_deref(),
    }
}

struct ParsedActionBody {
    lookup_receipt: bool,
    observe_receipt: bool,
    input: Map<String, Value>,
    preconditions: BTreeMap<String, String>,
    target_input: Option<String>,
    attachments: Vec<ActionRequestAttachment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParseActionError {
    field_path: String,
}

impl ParseActionError {
    fn at(field_path: impl Into<String>) -> Self {
        Self {
            field_path: field_path.into(),
        }
    }
}

fn condition_inputs(action: &CompiledAction) -> BTreeSet<&str> {
    crate::plan::condition_inputs(action)
}

fn parse_body(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    kind: ActionRouteKind,
    bytes: &[u8],
) -> Result<ParsedActionBody, ParseActionError> {
    let value = parse_json_strict(bytes).map_err(|_| ParseActionError::at(""))?;
    let envelope = value.as_object().ok_or_else(|| ParseActionError::at(""))?;
    // The original closed envelope requires top-level input. A server
    // without receipt lookup support therefore refuses the wrapper.
    for key in ["lookupReceipt", "observeReceipt"] {
        let Some(command) = envelope.get(key) else {
            continue;
        };
        if envelope.len() != 1 || !action.supports_receipt_lookup(kind) {
            return Err(ParseActionError::at(""));
        }
        let command = command
            .as_object()
            .ok_or_else(|| ParseActionError::at(format!("/{key}")))?;
        let mut parsed = parse_action_envelope(registry, action, kind, command)
            .map_err(|error| ParseActionError::at(format!("/{key}{}", error.field_path)))?;
        parsed.lookup_receipt = true;
        parsed.observe_receipt = key == "observeReceipt";
        return Ok(parsed);
    }
    parse_action_envelope(registry, action, kind, envelope)
}

fn parse_action_envelope(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    kind: ActionRouteKind,
    envelope: &Map<String, Value>,
) -> Result<ParsedActionBody, ParseActionError> {
    let accepts_attachments = takes_files(action, kind);
    if envelope.keys().any(|name| {
        name != "input"
            && (name != "preconditions" || kind != ActionRouteKind::Invoke)
            && (name != "targetInput" || kind != ActionRouteKind::Availability)
            && (name != "attachments" || !accepts_attachments)
    }) {
        return Err(ParseActionError::at(""));
    }
    let wire_input = envelope
        .get("input")
        .and_then(Value::as_object)
        .ok_or_else(|| ParseActionError::at("/input"))?;
    let condition_inputs = condition_inputs(action);
    let accepted_inputs = action
        .inputs
        .iter()
        .filter(|input| {
            kind != ActionRouteKind::TargetConditions
                || condition_inputs.contains(input.id.as_str())
        })
        .collect::<Vec<_>>();
    let mut input = Map::new();
    for (name, value) in wire_input {
        let declared = action
            .inputs
            .iter()
            .find(|input| input.api_name == *name)
            .ok_or_else(|| ParseActionError::at("/input"))?;
        if !accepted_inputs.iter().any(|input| input.id == declared.id) {
            return Err(ParseActionError::at(json_pointer([
                "input",
                declared.api_name.as_str(),
            ])));
        }
        let nullable = action.handler.is_some()
            && !declared.required
            && kind != ActionRouteKind::TargetConditions
            && !condition_inputs.contains(declared.id.as_str());
        let valid = if nullable && value.is_null() {
            true
        } else if action.handler.is_some() {
            crate::action_handler::validate_input_value(value, &declared.field_type).is_ok()
        } else {
            validate_field_value(FieldValue::Json(value), &declared.field_type)
        };
        if !valid {
            return Err(ParseActionError::at(json_pointer([
                "input",
                declared.api_name.as_str(),
            ])));
        }
        input.insert(declared.id.clone(), value.clone());
    }
    if let Some(declared) = accepted_inputs.iter().find(|declared| {
        kind != ActionRouteKind::Availability
            && (declared.required
                || kind == ActionRouteKind::TargetConditions
                || condition_inputs.contains(declared.id.as_str()))
            && !input.contains_key(&declared.id)
    }) {
        return Err(ParseActionError::at(json_pointer([
            "input",
            declared.api_name.as_str(),
        ])));
    }
    let mut preconditions = BTreeMap::new();
    if kind == ActionRouteKind::Invoke {
        if let Some(name) = crate::plan::input_for_empty_effect(registry, action, &input) {
            return Err(ParseActionError::at(json_pointer(["input", name])));
        }
        if let Some(value) = envelope.get("preconditions") {
            for (name, value) in value
                .as_object()
                .ok_or_else(|| ParseActionError::at("/preconditions"))?
            {
                let declared = action
                    .inputs
                    .iter()
                    .find(|input| input.api_name == *name)
                    .ok_or_else(|| ParseActionError::at("/preconditions"))?;
                if !condition_inputs.contains(declared.id.as_str()) {
                    return Err(ParseActionError::at(json_pointer([
                        "preconditions",
                        declared.api_name.as_str(),
                    ])));
                }
                let condition = value.as_object().ok_or_else(|| {
                    ParseActionError::at(json_pointer([
                        "preconditions",
                        declared.api_name.as_str(),
                    ]))
                })?;
                if condition.is_empty() {
                    return Err(ParseActionError::at(json_pointer([
                        "preconditions",
                        declared.api_name.as_str(),
                        "ifMatch",
                    ])));
                }
                if condition.len() != 1 {
                    return Err(ParseActionError::at(json_pointer([
                        "preconditions",
                        declared.api_name.as_str(),
                    ])));
                }
                let tag = condition
                    .get("ifMatch")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ParseActionError::at(json_pointer([
                            "preconditions",
                            declared.api_name.as_str(),
                        ]))
                    })?;
                if !valid_action_condition(tag) {
                    return Err(ParseActionError::at(json_pointer([
                        "preconditions",
                        declared.api_name.as_str(),
                        "ifMatch",
                    ])));
                }
                preconditions.insert(declared.id.clone(), tag.to_owned());
            }
        } else if !condition_inputs.is_empty() {
            return Err(ParseActionError::at("/preconditions"));
        }
        if let Some(input_id) = condition_inputs
            .iter()
            .find(|id| !preconditions.contains_key(**id))
        {
            let declared = action
                .inputs
                .iter()
                .find(|input| input.id == *input_id)
                .expect("condition input refers to compiled action input");
            return Err(ParseActionError::at(json_pointer([
                "preconditions",
                declared.api_name.as_str(),
            ])));
        }
    }
    let target_input = if kind == ActionRouteKind::Availability {
        let target = envelope
            .get("targetInput")
            .and_then(Value::as_str)
            .and_then(|name| action.inputs.iter().find(|input| input.api_name == name))
            .filter(|input| matches!(input.field_type, FieldTypeSource::Reference { .. }))
            .ok_or_else(|| ParseActionError::at("/targetInput"))?;
        if !input
            .get(&target.id)
            .and_then(Value::as_str)
            .is_some_and(valid_canonical_record_uuid)
        {
            return Err(ParseActionError::at(json_pointer([
                "input",
                target.api_name.as_str(),
            ])));
        }
        Some(target.id.clone())
    } else {
        None
    };
    let attachments = if accepts_attachments {
        parse_attachments(action, envelope.get("attachments"))?
    } else {
        Vec::new()
    };
    Ok(ParsedActionBody {
        lookup_receipt: false,
        observe_receipt: false,
        input,
        preconditions,
        target_input,
        attachments,
    })
}

/// Parses the `attachments` member: exactly one file object per declared
/// Action attachment name, each with a media type, a lowercase sha256 and
/// canonical standard base64 content. Slot limits are checked afterwards so
/// they refuse with their own problem codes.
fn parse_attachments(
    action: &CompiledAction,
    value: Option<&Value>,
) -> Result<Vec<ActionRequestAttachment>, ParseActionError> {
    use base64::Engine as _;
    let members = value
        .and_then(Value::as_object)
        .ok_or_else(|| ParseActionError::at("/attachments"))?;
    if members
        .keys()
        .any(|name| !action.attachments.contains_key(name))
    {
        return Err(ParseActionError::at("/attachments"));
    }
    let mut attachments = Vec::with_capacity(action.attachments.len());
    for name in action.attachments.keys() {
        let at = |member: &str| {
            ParseActionError::at(if member.is_empty() {
                json_pointer(["attachments", name.as_str()])
            } else {
                json_pointer(["attachments", name.as_str(), member])
            })
        };
        let file = members
            .get(name)
            .and_then(Value::as_object)
            .ok_or_else(|| at(""))?;
        if file
            .keys()
            .any(|member| !matches!(member.as_str(), "contentType" | "sha256" | "content"))
        {
            return Err(at(""));
        }
        let content_type = file
            .get("contentType")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| at("contentType"))?;
        let sha256 = file
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|value| valid_lowercase_sha256(value))
            .ok_or_else(|| at("sha256"))?;
        let content = file
            .get("content")
            .and_then(Value::as_str)
            .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
            .filter(|bytes| !bytes.is_empty())
            .ok_or_else(|| at("content"))?;
        attachments.push(ActionRequestAttachment {
            name: name.clone(),
            content_type: content_type.to_owned(),
            sha256: sha256.to_owned(),
            content,
        });
    }
    Ok(attachments)
}

fn valid_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether a request on this route carries request files: only the invocation
/// of an Action that declares them does.
fn takes_files(action: &CompiledAction, kind: ActionRouteKind) -> bool {
    kind == ActionRouteKind::Invoke && !action.attachments.is_empty()
}

/// The largest request body an Action route accepts: its snapshot budget,
/// plus, on a route that takes files, room for each declared file at its slot
/// limit in base64 with its member framing. A larger body on a route that
/// takes files is refused as `attachment.too-large`, and on any other route as
/// an invalid request.
fn maximum_action_body_bytes(action: &CompiledAction, kind: ActionRouteKind) -> usize {
    let snapshot = action.maximum_snapshot_bytes as usize;
    if !takes_files(action, kind) {
        return snapshot;
    }
    action
        .attachments
        .iter()
        .fold(snapshot + 32, |total, (name, attachment)| {
            let encoded = (attachment.maximum_bytes as usize).div_ceil(3) * 4;
            total + encoded + name.len() + 512
        })
}

/// Why an Action request body was not read.
pub(super) enum ActionBodyError {
    /// The body is longer than the route reads.
    TooLarge,
    /// The body is empty or its stream failed.
    Invalid,
}

/// Reads at most `maximum_bytes` of an Action or attachment body. Unlike a plain
/// bounded read, it tells a body that is too long apart from a broken one.
pub(super) async fn read_action_body(
    mut body: Body,
    maximum_bytes: usize,
) -> Result<Vec<u8>, ActionBodyError> {
    use axum::body::HttpBody as _;

    let mut bytes = Vec::new();
    while let Some(frame) =
        std::future::poll_fn(|context| std::pin::Pin::new(&mut body).poll_frame(context)).await
    {
        let frame = frame.map_err(|_| ActionBodyError::Invalid)?;
        // A trailers frame carries no body bytes.
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > maximum_bytes - bytes.len() {
            return Err(ActionBodyError::TooLarge);
        }
        bytes.extend_from_slice(&data);
    }
    if bytes.is_empty() {
        return Err(ActionBodyError::Invalid);
    }
    Ok(bytes)
}

fn valid_action_condition(value: &str) -> bool {
    // The action protocol carries an opaque strong condition, not an ordinary
    // record GET validator. Its binding is checked under current action authority.
    value.len() > 2
        && value.len() <= 256
        && value.starts_with('"')
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
}

fn invalid_action_request(error: ParseActionError) -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        "Bad Request",
        "The request is invalid.",
        "request.invalid",
        error.field_path,
    )
}

fn json_pointer<const N: usize>(segments: [&str; N]) -> String {
    let mut pointer = String::new();
    for segment in segments {
        pointer.push('/');
        pointer.push_str(&json_pointer_segment(segment));
    }
    pointer
}

fn json_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}
