// SPDX-License-Identifier: Apache-2.0

//! Read-only dry-run Action availability (#3524 D1-D7, D10).
//!
//! Never reserves a record, never grants authority, and never invokes external
//! Evidence. Authority runs first and refuses with 403 or concealed 404
//! whatever guards decide. Every dry-run SQL query executes inside a
//! `READ ONLY`, `READ COMMITTED` transaction under the shared advisory fence
//! and always rolls back.

use super::*;
use crate::action_handler::{ActionHandlerError, ActionHandlerOutcome};
use crate::contract::{ConstraintSource, FieldTypeSource};
use crate::model::{
    record_target_input, CompiledAction, CompiledActionExecution, CompiledCommitGuard,
    CompiledPlanEffect, CompiledPlanMutation, CompiledPlanTargetBinding, CompiledPlanValue,
    DisclosureWithhold,
};
use crate::postgres::availability::{
    begin_availability_read_transaction, check_candidate_record_rules_readonly, is_non_jsonb_field,
    observe_target_guards_and_row, record_rule_fields, AvailabilityReadError,
};
use crate::postgres::{ActionClaimContext, ActionTargetMembershipObservation, ClaimContext};

/// Maximum number of Actions evaluated inline by `GET /v1/records/{type}/{id}?include=actions`.
const MAX_INLINE_RECORD_ACTIONS: usize = 32;

/// Bounded per-request CPU deadline for dry-run Rhai plan evaluation.
const DRY_RUN_PLAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum AvailabilityStage {
    Authority,
    Guards,
    InputRules,
    Plan,
    RecordRules,
    WriteBoundary,
    Uniqueness,
    Identifiers,
    Attachments,
    Evidence,
}

impl AvailabilityStage {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::Guards => "guards",
            Self::InputRules => "input-rules",
            Self::Plan => "plan",
            Self::RecordRules => "record-rules",
            Self::WriteBoundary => "write-boundary",
            Self::Uniqueness => "uniqueness",
            Self::Identifiers => "identifiers",
            Self::Attachments => "attachments",
            Self::Evidence => "evidence",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NotCheckedReason {
    DryRun,
    ExternalCall,
    EarlierRefusal,
    NotDisclosed,
    InputRequired,
}

impl NotCheckedReason {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry-run",
            Self::ExternalCall => "external-call",
            Self::EarlierRefusal => "earlier-refusal",
            Self::NotDisclosed => "not-disclosed",
            Self::InputRequired => "input-required",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AvailabilityReason {
    GuardNotSatisfied,
    InputRuleFailed,
    PlanRefused,
    RecordRuleFailed,
    OutsideBoundary,
    InputRequired,
    NotDisclosed,
    ExternalCall,
    DryRun,
}

impl AvailabilityReason {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::GuardNotSatisfied => "guard-not-satisfied",
            Self::InputRuleFailed => "input-rule-failed",
            Self::PlanRefused => "plan-refused",
            Self::RecordRuleFailed => "record-rule-failed",
            Self::OutsideBoundary => "outside-boundary",
            Self::InputRequired => "input-required",
            Self::NotDisclosed => "not-disclosed",
            Self::ExternalCall => "external-call",
            Self::DryRun => "dry-run",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Availability {
    pub(super) available: Option<bool>,
    pub(super) reason: Option<AvailabilityReason>,
    pub(super) code: Option<String>,
    pub(super) label: Option<String>,
    pub(super) observed_revision: Option<u64>,
    pub(super) checked: Vec<AvailabilityStage>,
    pub(super) not_checked: BTreeMap<AvailabilityStage, NotCheckedReason>,
    pub(super) missing_inputs: Option<BTreeSet<String>>,
}

impl Availability {
    pub(super) fn value(&self) -> Value {
        let mut object = Map::new();
        object.insert("available".to_owned(), json!(self.available));
        if self.available != Some(true) {
            if let Some(reason) = self.reason {
                object.insert("reason".to_owned(), json!(reason.as_str()));
                if reason == AvailabilityReason::InputRequired {
                    if let Some(inputs) = &self.missing_inputs {
                        object.insert("missingInputs".to_owned(), json!(inputs));
                    }
                }
                if reason != AvailabilityReason::NotDisclosed {
                    if let Some(code) = &self.code {
                        object.insert("code".to_owned(), json!(code));
                        if let Some(label) = &self.label {
                            object.insert("label".to_owned(), json!(label));
                        }
                    }
                }
            }
        }
        object.insert("observedRevision".to_owned(), json!(self.observed_revision));
        let checked = self
            .checked
            .iter()
            .map(|stage| Value::String(stage.as_str().to_owned()))
            .collect::<Vec<_>>();
        object.insert("checked".to_owned(), Value::Array(checked));
        let mut not_checked = Map::new();
        for (stage, reason) in &self.not_checked {
            not_checked.insert(
                stage.as_str().to_owned(),
                Value::String(reason.as_str().to_owned()),
            );
        }
        object.insert("notChecked".to_owned(), Value::Object(not_checked));
        Value::Object(object)
    }

    fn outcome_vocabulary(&self) -> &'static str {
        if self.available == Some(true) {
            "available"
        } else if let Some(reason) = self.reason {
            reason.as_str()
        } else {
            "unavailable"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObserveMode {
    Full,
    GuardsOnly,
}

#[allow(clippy::too_many_arguments)] // One request's observation inputs plus the instant it reads at.
pub(super) async fn observe(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    input: &Map<String, Value>,
    target_input: &str,
    correlation: &RequestCorrelation,
    now: time::OffsetDateTime,
) -> Result<Availability, Response> {
    observe_inner(
        service,
        action,
        claims,
        headers,
        input,
        target_input,
        correlation,
        now,
        ObserveMode::Full,
    )
    .await
}

/// Placeholder non-null UUID used during dry-run `RecordRules` nullness checks
/// when a `Create` effect or mutation binds a `Reference`/`Uuid` field via `FromEffect`.
const DRY_RUN_EFFECT_PLACEHOLDER_UUID: &str = "00000000-0000-4000-8000-000000000000";

fn authorize_availability_route<'a>(
    service: &'a HttpService,
    action: &'a CompiledAction,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Option<(&'static str, ObserveMode, AuthorizedActionSurface<'a>)> {
    let (route, kind, mode) = match &action.execution {
        CompiledActionExecution::Immediate => {
            let route = service.registry.actions().routes.iter().find(|route| {
                route.action_id == action.id && route.kind == ActionRouteKind::Availability
            })?;
            (route, "immediate", ObserveMode::Full)
        }
        CompiledActionExecution::Proposal { .. } => {
            let route = service.registry.actions().routes.iter().find(|route| {
                route.action_id == action.id && route.operation == Operation::Start
            })?;
            (route, "proposal", ObserveMode::GuardsOnly)
        }
    };
    let surface =
        authorize_action_mode(service, route, claims, options, true, ordinary_action_grant).ok()?;
    if surface.context.selected_profile() != selected_profile {
        return None;
    }
    Some((kind, mode, surface))
}

/// Returns whether `claims` is authorized to observe inline availability for
/// `action` under `selected_profile`, enforcing the same claim checks as
/// `observe_for_record_get`.
pub(in crate::api) fn action_authorized_for_profile(
    service: &HttpService,
    action: &CompiledAction,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
) -> bool {
    let mut options = QueryOptions::default();
    options.parsed.access_profile = Some(selected_profile.to_owned());
    authorize_availability_route(service, action, selected_profile, claims, &options).is_some()
}

/// Whether `action` can be narrowed to the party the request names, as Invoke
/// narrows it. Always true for a request that names none and needs none.
pub(in crate::api) fn action_binds_named_party(
    service: &HttpService,
    action: &CompiledAction,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> bool {
    let mut options = QueryOptions::default();
    options.parsed.access_profile = Some(selected_profile.to_owned());
    authorize_availability_route(service, action, selected_profile, claims, &options).is_some_and(
        |(_, _, mut surface)| {
            super::super::acting_for::bind_action_acting_for(
                &service.registry,
                &mut surface,
                claims,
                headers,
            )
            .is_ok()
        },
    )
}

/// Answer `outside-boundary` for every Action in `refused` beside each listed
/// Record, whatever its guards decided. The other answers stay as read.
pub(in crate::api) fn refuse_listed_actions(
    response: HeldReadResponse,
    refused: &BTreeSet<String>,
) -> Result<HeldReadResponse, ReadServiceError> {
    if refused.is_empty() {
        return Ok(response);
    }
    let mut body: Value =
        serde_json::from_slice(response.body()).map_err(|_| ReadServiceError::Unavailable)?;
    let items = body
        .get_mut("items")
        .and_then(Value::as_array_mut)
        .ok_or(ReadServiceError::Unavailable)?;
    for item in items {
        let actions = item
            .get_mut("actions")
            .and_then(Value::as_array_mut)
            .ok_or(ReadServiceError::Unavailable)?;
        for entry in actions {
            if entry["action"]
                .as_str()
                .is_some_and(|action| refused.contains(action))
            {
                entry["availability"] = json!({
                    "available": false,
                    "reason": AvailabilityReason::OutsideBoundary.as_str(),
                });
            }
        }
    }
    match response.content_type() {
        "application/ld+json" => HeldReadResponse::from_json_ld(&body),
        _ => HeldReadResponse::from_json(&body),
    }
}

/// Evaluate inline Action availability for `GET /v1/records/{type}/{id}?include=actions`
/// (D3 integration entry point).
///
/// Collects all immediate and proposal Actions targeting `entity.id` offered to
/// `selected_profile`, sorted deterministically by action id. Refuses with
/// `400 query.invalid` if more than 32 Actions match.
#[allow(clippy::too_many_arguments)]
pub(in crate::api) async fn observe_for_record_get(
    service: &HttpService,
    entity: &CompiledEntity,
    record_id: &str,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    correlation: &RequestCorrelation,
) -> Result<Vec<Value>, Response> {
    if !valid_canonical_record_uuid(record_id) {
        return Err(unavailable());
    }
    let now = correlation.request_instant();
    let mut options = QueryOptions::default();
    options.parsed.access_profile = Some(selected_profile.to_owned());

    struct Candidate<'a> {
        action_id: String,
        kind: &'static str,
        mode: ObserveMode,
        surface: AuthorizedActionSurface<'a>,
        target_input: String,
    }

    let mut candidates = Vec::new();
    for action in &service.registry.actions().actions {
        let Some(target_input) = record_target_input(action, &entity.id) else {
            continue;
        };
        let Some((kind, mode, surface)) =
            authorize_availability_route(service, action, selected_profile, claims, &options)
        else {
            continue;
        };
        candidates.push(Candidate {
            action_id: action.id.clone(),
            kind,
            mode,
            surface,
            target_input: target_input.to_owned(),
        });
    }

    candidates.sort_by(|a, b| a.action_id.cmp(&b.action_id));
    if candidates.len() > MAX_INLINE_RECORD_ACTIONS {
        return Err(crate::correlation::problem_response(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "Too many actions target this record type for inline availability.",
            "query.invalid",
        ));
    }

    let mut results = Vec::with_capacity(candidates.len());
    for mut candidate in candidates {
        let mut input = Map::new();
        input.insert(
            candidate.target_input.clone(),
            Value::String(record_id.to_owned()),
        );
        let item_correlation = correlation.read_item();
        // The party that narrowed the Record read narrows each Action too. An
        // Action that cannot be narrowed to it refuses the caller, as Invoke
        // would, so it is never answered for every party at once.
        let bound = super::super::acting_for::bind_action_acting_for(
            &service.registry,
            &mut candidate.surface,
            claims,
            headers,
        )
        .is_ok();
        let observed = if bound {
            match observe_inner(
                service,
                &candidate.surface,
                claims,
                headers,
                &input,
                &candidate.target_input,
                &item_correlation,
                now,
                candidate.mode,
            )
            .await
            {
                Ok(result) => Some(result),
                Err(response)
                    if matches!(
                        response.status(),
                        StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
                    ) =>
                {
                    None
                }
                Err(response) => return Err(response),
            }
        } else {
            None
        };
        let availability = match observed {
            Some(availability) => availability,
            None => {
                let mut not_checked = BTreeMap::new();
                populate_skipped_stages(
                    &service.registry,
                    candidate.surface.action,
                    &candidate.surface.context,
                    entity,
                    None,
                    candidate.mode,
                    &mut not_checked,
                    NotCheckedReason::EarlierRefusal,
                    true,
                );
                let refused = Availability {
                    available: Some(false),
                    reason: Some(AvailabilityReason::OutsideBoundary),
                    code: None,
                    label: None,
                    observed_revision: None,
                    checked: vec![AvailabilityStage::Authority],
                    not_checked,
                    missing_inputs: None,
                };
                audit_answer_without_dry_run(
                    service,
                    &candidate.surface,
                    entity,
                    record_id,
                    &refused,
                    &item_correlation,
                )
                .await?;
                refused
            }
        };
        results.push(json!({
            "action": candidate.action_id,
            "kind": candidate.kind,
            "availability": availability.value(),
        }));
    }
    Ok(results)
}

fn action_has_input_rules(action: &CompiledAction) -> bool {
    action.inputs.iter().any(|input| {
        input.required_when.is_some()
            || input.allowed_when.is_some()
            || input.derived_required_when.is_some()
            || input.derived_allowed_when.is_some()
    })
}

fn entity_has_record_rules(entity: &CompiledEntity) -> bool {
    entity
        .fields
        .values()
        .any(|field| field.required_when.is_some() || field.allowed_when.is_some())
        || entity
            .constraints
            .values()
            .any(|constraint| matches!(constraint, ConstraintSource::Compare { .. }))
}

fn entity_has_record_disclosure(entity: &CompiledEntity, profile: &str) -> bool {
    crate::disclosure::plan(entity, profile)
        .conditions()
        .iter()
        .any(|condition| matches!(condition.withhold, DisclosureWithhold::Record))
}

fn entity_has_uniqueness(entity: &CompiledEntity) -> bool {
    entity.constraints.values().any(|constraint| {
        matches!(
            constraint,
            ConstraintSource::Unique { .. } | ConstraintSource::TemporalNonOverlap { .. }
        )
    })
}

fn action_target_entities<'a>(
    registry: &'a CompiledRegistry,
    action: &CompiledAction,
    primary_entity: &'a CompiledEntity,
    effects: Option<&[CompiledPlanEffect]>,
) -> Vec<&'a CompiledEntity> {
    let mut ids = BTreeSet::new();
    ids.insert(primary_entity.id.as_str());
    if let Some(effects) = effects {
        for effect in effects {
            ids.insert(effect.target.entity_id.as_str());
        }
    } else {
        for effect in &action.effects {
            ids.insert(effect.target.entity_id.as_str());
        }
        if let Some(handler) = &action.handler {
            for write in &handler.writes {
                ids.insert(write.ceiling.target_entity_id.as_str());
            }
        }
    }
    ids.into_iter()
        .filter_map(|id| registry.entities().get(id))
        .collect()
}

fn action_has_identifiers(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    primary_entity: &CompiledEntity,
    effects: Option<&[CompiledPlanEffect]>,
) -> bool {
    if let Some(effects) = effects {
        return effects.iter().any(|effect| {
            let Some(entity) = registry.entities().get(&effect.target.entity_id) else {
                return false;
            };
            match effect.target.binding {
                CompiledPlanTargetBinding::Create => {
                    entity.fields.values().any(|field| field.generate.is_some())
                }
                CompiledPlanTargetBinding::Existing { .. } => {
                    effect.mutations.iter().any(|mutation| match mutation {
                        CompiledPlanMutation::Set { field, .. } => entity
                            .fields
                            .get(field)
                            .is_some_and(|f| f.generate.is_some()),
                        CompiledPlanMutation::Clear { .. } => false,
                    })
                }
            }
        });
    }
    action_target_entities(registry, action, primary_entity, None)
        .into_iter()
        .any(|entity| entity.fields.values().any(|field| field.generate.is_some()))
}

fn action_has_evidence(action: &CompiledAction) -> bool {
    action.approval.is_some() || !action.evidence.is_empty() || !action.commit_evidence.is_empty()
}

fn target_membership<'a>(
    context: &'a AuthorizedActionContext,
    entity: &CompiledEntity,
) -> &'a [crate::model::CompiledMembershipBoundary] {
    context
        .target_memberships()
        .get(&entity.id)
        .map_or(&[], Vec::as_slice)
}

/// Whether the caller's memberships admit a write that leaves a row as
/// `after`. The write tests the same keys under row locks, which a read-only
/// transaction cannot take.
async fn memberships_admit(
    tx: &tokio_postgres::Transaction<'_>,
    profile: &str,
    memberships: &[crate::model::CompiledMembershipBoundary],
    record_id: Option<Uuid>,
    base: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
) -> Result<bool, AvailabilityReadError> {
    crate::mutation::action_write_stays_in_reach(tx, profile, memberships, record_id, base, after)
        .await
        .map_err(|_| AvailabilityReadError::Unavailable)
}

fn action_has_write_boundary(
    context: &AuthorizedActionContext,
    entity: &CompiledEntity,
    profile: &str,
) -> bool {
    context
        .target_authority()
        .get(&entity.id)
        .is_some_and(|b| !b.is_empty())
        || !target_membership(context, entity).is_empty()
        || entity_has_record_disclosure(entity, profile)
}

#[allow(clippy::too_many_arguments)]
fn populate_never_run_stages(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    primary_entity: &CompiledEntity,
    effects: Option<&[CompiledPlanEffect]>,
    not_checked: &mut BTreeMap<AvailabilityStage, NotCheckedReason>,
) {
    let targets = action_target_entities(registry, action, primary_entity, effects);
    if targets.iter().any(|entity| entity_has_uniqueness(entity)) {
        not_checked
            .entry(AvailabilityStage::Uniqueness)
            .or_insert(NotCheckedReason::DryRun);
    }
    if action_has_identifiers(registry, action, primary_entity, effects) {
        not_checked
            .entry(AvailabilityStage::Identifiers)
            .or_insert(NotCheckedReason::DryRun);
    }
    if !action.attachments.is_empty() {
        not_checked
            .entry(AvailabilityStage::Attachments)
            .or_insert(NotCheckedReason::DryRun);
    }
    if action_has_evidence(action) {
        not_checked
            .entry(AvailabilityStage::Evidence)
            .or_insert(NotCheckedReason::ExternalCall);
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_skipped_stages(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    context: &AuthorizedActionContext,
    primary_entity: &CompiledEntity,
    effects: Option<&[CompiledPlanEffect]>,
    mode: ObserveMode,
    not_checked: &mut BTreeMap<AvailabilityStage, NotCheckedReason>,
    skip_reason: NotCheckedReason,
    include_guards: bool,
) {
    let has_guards = action
        .requires
        .iter()
        .any(|guard| !guard.revision_unchanged);
    if include_guards && has_guards {
        not_checked
            .entry(AvailabilityStage::Guards)
            .or_insert(skip_reason);
    }
    let stage_reason = if mode == ObserveMode::GuardsOnly {
        NotCheckedReason::DryRun
    } else {
        skip_reason
    };
    if action_has_input_rules(action) {
        not_checked
            .entry(AvailabilityStage::InputRules)
            .or_insert(stage_reason);
    }
    not_checked
        .entry(AvailabilityStage::Plan)
        .or_insert(stage_reason);
    let targets = action_target_entities(registry, action, primary_entity, effects);
    if targets.iter().any(|entity| entity_has_record_rules(entity)) {
        not_checked
            .entry(AvailabilityStage::RecordRules)
            .or_insert(stage_reason);
    }
    if targets
        .iter()
        .any(|target| action_has_write_boundary(context, target, context.selected_profile()))
    {
        not_checked
            .entry(AvailabilityStage::WriteBoundary)
            .or_insert(stage_reason);
    }
    populate_never_run_stages(registry, action, primary_entity, effects, not_checked);
}

async fn begin_availability_attempt(
    mutations: &crate::postgres::PostgresRecordMutationService,
    action: &AuthorizedActionSurface<'_>,
    record_id: &str,
    correlation: &RequestCorrelation,
) -> Result<registry_platform_audit::AuditRequest, Response> {
    let claims = build_action_claims(&action.context).map_err(|response| *response)?;
    crate::audit::begin_availability_pre_io_audit(
        mutations.audit(),
        mutations.expected(),
        &claims,
        &action.route.id,
        record_id,
        correlation,
    )
    .await
    .map_err(|_| unavailable())
}

#[allow(clippy::too_many_arguments)]
async fn finish_availability_attempt(
    attempt: registry_platform_audit::AuditRequest,
    mutations: &crate::postgres::PostgresRecordMutationService,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    record_id: &str,
    availability_outcome: &'static str,
    record_revision: Option<i64>,
    correlation: &RequestCorrelation,
) -> Result<(), Response> {
    let terminal = crate::audit::availability_terminal_record(
        mutations.audit().profile(),
        crate::audit::AvailabilityTerminalAudit {
            context: action.context.audit_context().cloned(),
            action_id: &action.action.id,
            operation_id: &action.route.id,
            entity_id: &entity.id,
            target_record: record_id,
            package_revision: &mutations.expected().activation_id,
            selected_access_profile: action.context.selected_profile(),
            purpose_present: action.context.purpose().is_some(),
            principal: action.context.principal(),
            caller_issuer: action.context.caller_issuer(),
            record_revision,
            acting_for: action.context.acting_for(),
            availability_outcome,
            correlation: correlation.clone(),
        },
    )
    .map_err(|_| unavailable())?;
    attempt.finish(terminal).await.map_err(|_| unavailable())
}

/// Journal an answer that needed no dry run. It is released only after the
/// journal accepted it, as an answer of the dry run is.
async fn audit_answer_without_dry_run(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    record_id: &str,
    answer: &Availability,
    correlation: &RequestCorrelation,
) -> Result<(), Response> {
    #[cfg(test)]
    if service.mutations.is_none() {
        return Ok(());
    }
    let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
    let attempt = begin_availability_attempt(mutations, action, record_id, correlation).await?;
    finish_availability_attempt(
        attempt,
        mutations,
        action,
        entity,
        record_id,
        answer.outcome_vocabulary(),
        None,
        correlation,
    )
    .await
}

/// The answer when the profile cannot read every fact the Action checks. The
/// Record is not probed.
async fn answer_undisclosed_target(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    record_id: &str,
    mode: ObserveMode,
    correlation: &RequestCorrelation,
) -> Result<Availability, Response> {
    let mut not_checked = BTreeMap::new();
    populate_skipped_stages(
        &service.registry,
        action.action,
        &action.context,
        entity,
        None,
        mode,
        &mut not_checked,
        NotCheckedReason::NotDisclosed,
        true,
    );
    let answer = Availability {
        available: None,
        reason: Some(AvailabilityReason::NotDisclosed),
        code: None,
        label: None,
        observed_revision: None,
        checked: vec![AvailabilityStage::Authority],
        not_checked,
        missing_inputs: None,
    };
    audit_answer_without_dry_run(service, action, entity, record_id, &answer, correlation).await?;
    Ok(answer)
}

#[allow(clippy::too_many_arguments)]
async fn observe_inner(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    input: &Map<String, Value>,
    target_input: &str,
    correlation: &RequestCorrelation,
    now: time::OffsetDateTime,
    mode: ObserveMode,
) -> Result<Availability, Response> {
    let reference = action
        .action
        .inputs
        .iter()
        .find(|value| value.id == target_input)
        .ok_or_else(unavailable)?;
    let FieldTypeSource::Reference { target, .. } = &reference.field_type else {
        return Err(unavailable());
    };
    let record_id = input
        .get(target_input)
        .and_then(Value::as_str)
        .filter(|id| valid_canonical_record_uuid(id))
        .ok_or_else(unavailable)?;
    let record_uuid = Uuid::parse_str(record_id).map_err(|_| unavailable())?;
    let entity = service
        .registry
        .entities()
        .get(target)
        .ok_or_else(unavailable)?;
    let guards = target_value_guards(action.action, target_input);
    let guard_fields = guards
        .iter()
        .flat_map(|guard| guard.referenced_fields())
        .collect::<BTreeSet<_>>();

    // 1. Authority stage runs FIRST (D10): refuse with 403 or concealed 404
    // whatever guards decide.
    let Some(boundaries) = action.context.target_authority().get(target) else {
        return answer_undisclosed_target(service, action, entity, record_id, mode, correlation)
            .await;
    };
    let boundaries = boundaries
        .iter()
        .map(crate::postgres::api_boundary)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unavailable())?;

    if action.context.acting_for().is_some() {
        let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
        match mutations
            .verify_action_acting_for_held(&action.context)
            .await
        {
            Ok(()) => {}
            Err(crate::mutation::MutationError::ActingForNotHeld) => {
                return Err(super::super::acting_for::acting_for_not_held());
            }
            Err(_) => return Err(unavailable()),
        }
    }

    let target_read_correlation = correlation.read_item();
    let Some(observed) = observe_target(
        service,
        action.context.selected_profile(),
        claims,
        headers,
        action.context.acting_for(),
        entity,
        record_id,
        &guard_fields,
        &boundaries,
        action
            .context
            .target_memberships()
            .get(target)
            .map(Vec::as_slice)
            .unwrap_or_default(),
        &target_read_correlation,
    )
    .await?
    else {
        return answer_undisclosed_target(service, action, entity, record_id, mode, correlation)
            .await;
    };

    // Determine which guards have all their `{input}` operands present.
    let mut missing_inputs = BTreeSet::new();
    let mut runnable_guards: Vec<&CompiledCommitGuard> = Vec::new();
    for guard in &guards {
        let mut guard_missing = false;
        for input_id in guard.referenced_inputs() {
            if !input.contains_key(&input_id) {
                let declared = action
                    .action
                    .inputs
                    .iter()
                    .find(|declared| declared.id == input_id)
                    .ok_or_else(unavailable)?;
                missing_inputs.insert(declared.api_name.clone());
                guard_missing = true;
            }
        }
        if !guard_missing {
            runnable_guards.push(*guard);
        }
    }

    #[cfg(test)]
    if service.mutations.is_none() {
        return Ok(observe_mock_in_memory(
            service,
            action,
            entity,
            &guards,
            &runnable_guards,
            &missing_inputs,
            &observed,
            input,
            target_input,
            &boundaries,
            record_uuid,
            now,
            mode,
        ));
    }

    let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
    let read_claims = build_read_claims(
        &service.registry,
        &action.context,
        entity,
        &observed.read_boundaries,
    )
    .map_err(|response| *response)?;
    let pool = mutations.pool();
    let expected = mutations.expected();
    let lock_key = mutations.lock_key();
    let lock_timeout = mutations.lock_timeout();

    // Write pre-I/O Attempt audit BEFORE the READ ONLY transaction.
    let attempt = begin_availability_attempt(mutations, action, record_id, correlation).await?;

    let (result, audit_outcome, observed_rev_i64) = match run_dry_run_in_readonly_tx(
        service,
        &pool,
        lock_key,
        lock_timeout,
        expected,
        &read_claims,
        action,
        entity,
        record_id,
        record_uuid,
        &boundaries,
        input,
        target_input,
        &guards,
        &runnable_guards,
        &guard_fields,
        missing_inputs,
        observed.revision,
        now,
        mode,
    )
    .await
    {
        Ok(availability) => {
            let outcome = availability.outcome_vocabulary();
            let rev = availability
                .observed_revision
                .and_then(|value| i64::try_from(value).ok());
            (Ok(availability), outcome, rev)
        }
        Err(AvailabilityReadError::LockTimeout) => (Err(unavailable()), "unavailable", None),
        Err(AvailabilityReadError::Unavailable) => (Err(unavailable()), "unavailable", None),
    };

    // Write terminal audit AFTER the READ ONLY transaction (outside it).
    finish_availability_attempt(
        attempt,
        mutations,
        action,
        entity,
        record_id,
        audit_outcome,
        observed_rev_i64,
        correlation,
    )
    .await?;

    result
}

#[allow(clippy::too_many_arguments)]
async fn run_dry_run_in_readonly_tx(
    service: &HttpService,
    pool: &crate::postgres::RuntimePool,
    lock_key: crate::postgres::RegistryLockKey,
    lock_timeout: std::time::Duration,
    expected: &crate::postgres::ExpectedRegistryIdentity,
    read_claims: &ClaimContext,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    _record_id: &str,
    record_uuid: Uuid,
    boundaries: &[crate::postgres::RowBoundaryContext],
    input: &Map<String, Value>,
    target_input: &str,
    all_guards: &[&CompiledCommitGuard],
    runnable_guards: &[&CompiledCommitGuard],
    guard_fields: &BTreeSet<String>,
    mut missing_inputs: BTreeSet<String>,
    fallback_revision: u64,
    now: time::OffsetDateTime,
    mode: ObserveMode,
) -> Result<Availability, AvailabilityReadError> {
    let mut client = pool
        .get()
        .await
        .map_err(|_| AvailabilityReadError::Unavailable)?;
    let tx = begin_availability_read_transaction(
        &mut client,
        lock_key,
        lock_timeout,
        expected,
        read_claims,
    )
    .await?;

    let result = evaluate_stages_readonly(
        service,
        tx.transaction(),
        action,
        entity,
        record_uuid,
        boundaries,
        input,
        target_input,
        all_guards,
        runnable_guards,
        guard_fields,
        &mut missing_inputs,
        fallback_revision,
        now,
        mode,
    )
    .await;

    // ALWAYS roll back the READ ONLY transaction before returning.
    let _ = tx.rollback().await;
    result
}

fn fields_readable_by_profile(
    entity: &CompiledEntity,
    profile: &str,
    fields: &BTreeSet<String>,
) -> bool {
    let Some(access_profile) = entity.access_profiles.get(profile) else {
        return false;
    };
    fields
        .iter()
        .filter(|field_id| field_id.as_str() != entity.canonical_id.id)
        .all(|field_id| access_profile.readable_fields.contains(field_id.as_str()))
}

fn collect_write_boundary_fields(
    entity: &CompiledEntity,
    profile: &str,
    boundaries: &[crate::postgres::RowBoundaryContext],
    memberships: &[crate::model::CompiledMembershipBoundary],
) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    for field in boundaries.iter().map(|boundary| boundary.field()).chain(
        memberships
            .iter()
            .flat_map(crate::model::CompiledMembershipBoundary::target_fields),
    ) {
        if field != entity.canonical_id.id {
            fields.insert(field.to_owned());
        }
    }
    for condition in crate::disclosure::plan(entity, profile).conditions() {
        if matches!(condition.withhold, DisclosureWithhold::Record) {
            for subject in condition.when.subjects() {
                if subject != entity.canonical_id.id {
                    fields.insert(subject);
                }
            }
        }
    }
    fields
}

fn effect_has_write_boundary(
    context: &AuthorizedActionContext,
    registry: &CompiledRegistry,
    effects: &[CompiledPlanEffect],
    profile: &str,
) -> bool {
    effects.iter().any(|effect| {
        registry
            .entities()
            .get(&effect.target.entity_id)
            .is_some_and(|target| action_has_write_boundary(context, target, profile))
    })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_stages_readonly(
    service: &HttpService,
    tx: &tokio_postgres::Transaction<'_>,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    record_uuid: Uuid,
    boundaries: &[crate::postgres::RowBoundaryContext],
    input: &Map<String, Value>,
    target_input: &str,
    all_guards: &[&CompiledCommitGuard],
    runnable_guards: &[&CompiledCommitGuard],
    guard_fields: &BTreeSet<String>,
    missing_inputs: &mut BTreeSet<String>,
    _fallback_revision: u64,
    now: time::OffsetDateTime,
    mode: ObserveMode,
) -> Result<Availability, AvailabilityReadError> {
    let mut checked = vec![AvailabilityStage::Authority];
    let mut not_checked = BTreeMap::new();
    let selected_profile = action.context.selected_profile();
    let primary_has_wb = action_has_write_boundary(&action.context, entity, selected_profile);
    let primary_memberships = target_membership(&action.context, entity);
    let write_boundary_fields = if primary_has_wb {
        collect_write_boundary_fields(entity, selected_profile, boundaries, primary_memberships)
    } else {
        BTreeSet::new()
    };

    // Collect every field needed to evaluate record-rules and write-boundary on
    // the candidate row (excluding canonical id; encrypted/geometry only read nullness).
    let mut row_fields = BTreeSet::new();
    for field_id in entity.fields.keys() {
        row_fields.insert(field_id.clone());
    }

    let observation = observe_target_guards_and_row(
        tx,
        &service.registry,
        entity,
        record_uuid,
        selected_profile,
        runnable_guards,
        guard_fields,
        &write_boundary_fields,
        input,
        now,
        &row_fields,
    )
    .await?;
    // The row policies of this transaction hold the profile's Record
    // boundaries. The Action's own boundaries are tested here, because the row
    // may have changed since `observe_target` tested them.
    let within_target = match &observation {
        Some(obs) => crate::postgres::snapshot_matches_boundaries(
            entity,
            &obs.row_values,
            record_uuid,
            boundaries,
        )
        .map_err(|_| AvailabilityReadError::Unavailable)?,
        None => false,
    };
    let Some(obs) = observation.filter(|_| within_target) else {
        populate_skipped_stages(
            &service.registry,
            action.action,
            &action.context,
            entity,
            None,
            mode,
            &mut not_checked,
            NotCheckedReason::NotDisclosed,
            true,
        );
        return Ok(Availability {
            available: None,
            reason: Some(AvailabilityReason::NotDisclosed),
            code: None,
            label: None,
            observed_revision: None,
            checked,
            not_checked,
            missing_inputs: None,
        });
    };

    let revision = obs.revision;
    let guards_elsewhere = has_value_guards_elsewhere(action.action, target_input);

    // 2. Guards stage (only when Action has non-revision_unchanged guards on target_input).
    if !all_guards.is_empty() {
        if obs.guard_fields_withheld {
            populate_skipped_stages(
                &service.registry,
                action.action,
                &action.context,
                entity,
                None,
                mode,
                &mut not_checked,
                NotCheckedReason::NotDisclosed,
                true,
            );
            return Ok(Availability {
                available: None,
                reason: Some(AvailabilityReason::NotDisclosed),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
        for (guard, passed) in runnable_guards.iter().zip(obs.guard_results.iter()) {
            if !*passed {
                checked.push(AvailabilityStage::Guards);
                populate_skipped_stages(
                    &service.registry,
                    action.action,
                    &action.context,
                    entity,
                    None,
                    mode,
                    &mut not_checked,
                    NotCheckedReason::EarlierRefusal,
                    false,
                );
                return Ok(Availability {
                    available: Some(false),
                    reason: Some(AvailabilityReason::GuardNotSatisfied),
                    code: guard.reason.clone(),
                    label: guard.label.clone(),
                    observed_revision: Some(revision),
                    checked,
                    not_checked,
                    missing_inputs: None,
                });
            }
        }
        if !missing_inputs.is_empty() {
            not_checked.insert(AvailabilityStage::Guards, NotCheckedReason::InputRequired);
            if mode == ObserveMode::GuardsOnly {
                populate_skipped_stages(
                    &service.registry,
                    action.action,
                    &action.context,
                    entity,
                    None,
                    mode,
                    &mut not_checked,
                    NotCheckedReason::DryRun,
                    false,
                );
                return Ok(Availability {
                    available: None,
                    reason: Some(AvailabilityReason::InputRequired),
                    code: None,
                    label: None,
                    observed_revision: Some(revision),
                    checked,
                    not_checked,
                    missing_inputs: Some(missing_inputs.clone()),
                });
            }
        } else if !guards_elsewhere {
            checked.push(AvailabilityStage::Guards);
        }
    }
    if guards_elsewhere {
        not_checked
            .entry(AvailabilityStage::Guards)
            .or_insert(NotCheckedReason::DryRun);
    }

    // Proposal Actions in record GET return a guard-only answer.
    if mode == ObserveMode::GuardsOnly {
        populate_skipped_stages(
            &service.registry,
            action.action,
            &action.context,
            entity,
            None,
            mode,
            &mut not_checked,
            NotCheckedReason::DryRun,
            false,
        );
        return Ok(Availability {
            available: (!guards_elsewhere).then_some(true),
            reason: guards_elsewhere.then_some(AvailabilityReason::DryRun),
            code: None,
            label: None,
            observed_revision: Some(revision),
            checked,
            not_checked,
            missing_inputs: None,
        });
    }

    // Check static required inputs BEFORE input rules so missing required inputs
    // report `input-required` (with `missingInputs`) rather than `input-rule-failed`.
    for declared in &action.action.inputs {
        if declared.required && input.get(&declared.id).is_none_or(Value::is_null) {
            missing_inputs.insert(declared.api_name.clone());
        }
    }
    if !missing_inputs.is_empty() {
        if action_has_input_rules(action.action) {
            not_checked.insert(
                AvailabilityStage::InputRules,
                NotCheckedReason::InputRequired,
            );
        }
        not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::InputRequired);
        let targets = action_target_entities(&service.registry, action.action, entity, None);
        if targets.iter().any(|t| entity_has_record_rules(t)) {
            not_checked.insert(
                AvailabilityStage::RecordRules,
                NotCheckedReason::InputRequired,
            );
        }
        if targets
            .iter()
            .any(|t| action_has_write_boundary(&action.context, t, selected_profile))
        {
            not_checked.insert(
                AvailabilityStage::WriteBoundary,
                NotCheckedReason::InputRequired,
            );
        }
        populate_never_run_stages(
            &service.registry,
            action.action,
            entity,
            None,
            &mut not_checked,
        );
        return Ok(Availability {
            available: None,
            reason: Some(AvailabilityReason::InputRequired),
            code: None,
            label: None,
            observed_revision: Some(revision),
            checked,
            not_checked,
            missing_inputs: Some(missing_inputs.clone()),
        });
    }

    // 3. Input rules stage (authored or derived input rules).
    if action_has_input_rules(action.action) {
        let disclose_derived = crate::mutation::action_profile_discloses_derived_rules(
            &service.registry,
            action.action,
            action.context.selected_profile(),
        );
        match crate::mutation::check_action_input_field_rules(
            action.action,
            &service.registry,
            input,
            now,
            disclose_derived,
        ) {
            Ok(()) => {
                checked.push(AvailabilityStage::InputRules);
            }
            Err(_) => {
                checked.push(AvailabilityStage::InputRules);
                not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::EarlierRefusal);
                let targets =
                    action_target_entities(&service.registry, action.action, entity, None);
                if targets.iter().any(|t| entity_has_record_rules(t)) {
                    not_checked.insert(
                        AvailabilityStage::RecordRules,
                        NotCheckedReason::EarlierRefusal,
                    );
                }
                if targets
                    .iter()
                    .any(|t| action_has_write_boundary(&action.context, t, selected_profile))
                {
                    not_checked.insert(
                        AvailabilityStage::WriteBoundary,
                        NotCheckedReason::EarlierRefusal,
                    );
                }
                populate_never_run_stages(
                    &service.registry,
                    action.action,
                    entity,
                    None,
                    &mut not_checked,
                );
                return Ok(Availability {
                    available: Some(false),
                    reason: Some(AvailabilityReason::InputRuleFailed),
                    code: None,
                    label: None,
                    observed_revision: Some(revision),
                    checked,
                    not_checked,
                    missing_inputs: None,
                });
            }
        }
    }

    // 4. Plan stage (fixed effects or Rhai dry-run with ExternalCall halt).
    let evaluation_date =
        crate::predicate::registry_local_date(&service.registry, now).and_then(naive_date_to_time);
    if action.action.handler.as_ref().is_some_and(|h| h.uses_today) && evaluation_date.is_none() {
        return Err(AvailabilityReadError::Unavailable);
    }
    let deadline = std::time::Instant::now() + DRY_RUN_PLAN_BUDGET;
    let effects = match evaluate_plan_dry_run(action.action, input, evaluation_date, deadline)
        .await?
    {
        Ok(ActionHandlerOutcome::Effects(effects)) => {
            checked.push(AvailabilityStage::Plan);
            effects
        }
        Ok(ActionHandlerOutcome::Refusal(refusal)) => {
            checked.push(AvailabilityStage::Plan);
            let targets = action_target_entities(&service.registry, action.action, entity, None);
            if targets.iter().any(|t| entity_has_record_rules(t)) {
                not_checked.insert(
                    AvailabilityStage::RecordRules,
                    NotCheckedReason::EarlierRefusal,
                );
            }
            if targets
                .iter()
                .any(|t| action_has_write_boundary(&action.context, t, selected_profile))
            {
                not_checked.insert(
                    AvailabilityStage::WriteBoundary,
                    NotCheckedReason::EarlierRefusal,
                );
            }
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Ok(Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::PlanRefused),
                code: Some(refusal.code),
                label: Some(refusal.label),
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
        Err(diagnostic) if diagnostic.kind == ActionHandlerError::DryRunExternalCall => {
            not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::ExternalCall);
            not_checked.insert(AvailabilityStage::Evidence, NotCheckedReason::ExternalCall);
            let targets = action_target_entities(&service.registry, action.action, entity, None);
            if targets.iter().any(|t| entity_has_record_rules(t)) {
                not_checked.insert(
                    AvailabilityStage::RecordRules,
                    NotCheckedReason::ExternalCall,
                );
            }
            if targets
                .iter()
                .any(|t| action_has_write_boundary(&action.context, t, selected_profile))
            {
                not_checked.insert(
                    AvailabilityStage::WriteBoundary,
                    NotCheckedReason::ExternalCall,
                );
            }
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Ok(Availability {
                available: None,
                reason: Some(AvailabilityReason::ExternalCall),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
        Err(_) => return Err(AvailabilityReadError::Unavailable),
    };

    // 5. Record-rules stage on candidate row(s) from observed row + planned effects.
    let mut checked_any_record_rules = false;
    let mut skipped_secondary_record_rules = false;
    let mut skipped_secondary_write_boundary = false;
    let mut skipped_create_record_rules = false;
    let mut candidate_for_primary: Option<Map<String, Value>> = None;
    let mut create_wb_candidates: Vec<(&CompiledEntity, Map<String, Value>, &CompiledPlanEffect)> =
        Vec::new();
    let any_effect_has_wb = primary_has_wb
        || effect_has_write_boundary(
            &action.context,
            &service.registry,
            &effects,
            selected_profile,
        );
    let on_primary = |effect: &CompiledPlanEffect| match &effect.target.binding {
        CompiledPlanTargetBinding::Existing { input } => input == target_input,
        CompiledPlanTargetBinding::Create => false,
    };
    for effect in &effects {
        // The write applies every effect on one Record together.
        if candidate_for_primary.is_some() && on_primary(effect) {
            continue;
        }
        let Some(target_entity) = service.registry.entities().get(&effect.target.entity_id) else {
            return Err(AvailabilityReadError::Unavailable);
        };
        let (is_primary_existing, mut after_map, mut non_jsonb_presence) =
            match &effect.target.binding {
                CompiledPlanTargetBinding::Existing { input: eff_input }
                    if eff_input == target_input =>
                {
                    (true, obs.row_values.clone(), obs.non_jsonb_presence.clone())
                }
                CompiledPlanTargetBinding::Create => (false, Map::new(), BTreeMap::new()),
                CompiledPlanTargetBinding::Existing { .. } => {
                    if entity_has_record_rules(target_entity) {
                        skipped_secondary_record_rules = true;
                    }
                    if action_has_write_boundary(&action.context, target_entity, selected_profile) {
                        skipped_secondary_write_boundary = true;
                    }
                    continue;
                }
            };
        let mut has_unresolved_from_effect = false;
        for applied in effects.iter().filter(|applied| {
            std::ptr::eq(*applied, effect) || (is_primary_existing && on_primary(applied))
        }) {
            has_unresolved_from_effect |= apply_effect_mutations(
                target_entity,
                &applied.mutations,
                input,
                &mut after_map,
                &mut non_jsonb_presence,
            );
        }
        if entity_has_record_rules(target_entity) {
            if is_primary_existing {
                let rule_fields = record_rule_fields(target_entity);
                if !fields_readable_by_profile(target_entity, selected_profile, &rule_fields)
                    || obs.record_rule_fields_withheld
                {
                    not_checked.insert(
                        AvailabilityStage::RecordRules,
                        NotCheckedReason::NotDisclosed,
                    );
                    if any_effect_has_wb {
                        not_checked
                            .entry(AvailabilityStage::WriteBoundary)
                            .or_insert(NotCheckedReason::NotDisclosed);
                    }
                    populate_never_run_stages(
                        &service.registry,
                        action.action,
                        entity,
                        Some(&effects),
                        &mut not_checked,
                    );
                    return Ok(Availability {
                        available: None,
                        reason: Some(AvailabilityReason::NotDisclosed),
                        code: None,
                        label: None,
                        observed_revision: Some(revision),
                        checked,
                        not_checked,
                        missing_inputs: None,
                    });
                }
            }
            if !is_primary_existing && has_unresolved_from_effect {
                skipped_create_record_rules = true;
            } else {
                checked_any_record_rules = true;
                let violated = check_candidate_record_rules_readonly(
                    tx,
                    target_entity,
                    &after_map,
                    &non_jsonb_presence,
                )
                .await?;
                if !violated.is_empty() {
                    checked.push(AvailabilityStage::RecordRules);
                    if any_effect_has_wb {
                        not_checked.insert(
                            AvailabilityStage::WriteBoundary,
                            NotCheckedReason::EarlierRefusal,
                        );
                    }
                    populate_never_run_stages(
                        &service.registry,
                        action.action,
                        entity,
                        Some(&effects),
                        &mut not_checked,
                    );
                    return Ok(Availability {
                        available: Some(false),
                        reason: Some(AvailabilityReason::RecordRuleFailed),
                        code: None,
                        label: None,
                        observed_revision: Some(revision),
                        checked,
                        not_checked,
                        missing_inputs: None,
                    });
                }
            }
        }
        if is_primary_existing {
            candidate_for_primary = Some(after_map);
        } else if matches!(&effect.target.binding, CompiledPlanTargetBinding::Create)
            && action_has_write_boundary(&action.context, target_entity, selected_profile)
        {
            create_wb_candidates.push((target_entity, after_map, effect));
        }
    }
    if skipped_secondary_record_rules || skipped_create_record_rules {
        not_checked.insert(AvailabilityStage::RecordRules, NotCheckedReason::DryRun);
    } else if checked_any_record_rules {
        checked.push(AvailabilityStage::RecordRules);
    }

    // 6. Write-boundary stage on the post-write candidate row(s).
    let mut checked_any_write_boundary = false;
    let mut create_write_boundary_skipped = false;
    if primary_has_wb {
        if !fields_readable_by_profile(entity, selected_profile, &write_boundary_fields)
            || obs.write_boundary_fields_withheld
        {
            not_checked.insert(
                AvailabilityStage::WriteBoundary,
                NotCheckedReason::NotDisclosed,
            );
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                Some(&effects),
                &mut not_checked,
            );
            return Ok(Availability {
                available: None,
                reason: Some(AvailabilityReason::NotDisclosed),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
        checked_any_write_boundary = true;
        let after_map = candidate_for_primary.as_ref().unwrap_or(&obs.row_values);
        let boundary_ok = crate::postgres::snapshot_matches_boundaries(
            entity,
            after_map,
            record_uuid,
            boundaries,
        )
        .map_err(|_| AvailabilityReadError::Unavailable)?;
        let disclosure_withholds = crate::disclosure::plan(entity, selected_profile)
            .withholds_record(after_map)
            .map_err(|_| AvailabilityReadError::Unavailable)?;
        let member = memberships_admit(
            tx,
            selected_profile,
            primary_memberships,
            Some(record_uuid),
            Some(&obs.row_values),
            after_map,
        )
        .await?;
        if !boundary_ok || !member || disclosure_withholds {
            checked.push(AvailabilityStage::WriteBoundary);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                Some(&effects),
                &mut not_checked,
            );
            return Ok(Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::OutsideBoundary),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
    }
    for (create_entity, create_after_map, create_effect) in &create_wb_candidates {
        let raw_boundaries = action
            .context
            .target_authority()
            .get(&create_entity.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let memberships = target_membership(&action.context, create_entity);
        let disclosure = crate::disclosure::plan(create_entity, selected_profile);
        let has_from_effect_boundary_field = create_effect.mutations.iter().any(|mutation| {
            let CompiledPlanMutation::Set {
                field,
                value: CompiledPlanValue::FromEffect { .. },
            } = mutation
            else {
                return false;
            };
            raw_boundaries.iter().any(|b| b.field() == field.as_str())
                || memberships
                    .iter()
                    .any(|membership| membership.target_fields().contains(&field.as_str()))
                || disclosure.conditions().iter().any(|condition| {
                    matches!(condition.withhold, DisclosureWithhold::Record)
                        && condition.when.subjects().contains(field)
                })
        });
        let has_allocated_boundary = raw_boundaries
            .iter()
            .map(|boundary| boundary.field())
            .chain(
                memberships
                    .iter()
                    .flat_map(crate::model::CompiledMembershipBoundary::target_fields),
            )
            .any(|field| {
                field == create_entity.canonical_id.id
                    || create_entity
                        .fields
                        .get(field)
                        .is_some_and(|field| field.generate.is_some())
            });
        let has_allocated_record_disclosure = disclosure.conditions().iter().any(|condition| {
            matches!(condition.withhold, DisclosureWithhold::Record)
                && condition.when.subjects().iter().any(|field_id| {
                    create_entity
                        .fields
                        .get(field_id)
                        .is_some_and(|field| field.generate.is_some())
                })
        });
        if has_allocated_boundary
            || has_allocated_record_disclosure
            || has_from_effect_boundary_field
        {
            create_write_boundary_skipped = true;
            continue;
        }
        let create_boundaries = raw_boundaries
            .iter()
            .map(crate::postgres::api_boundary)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AvailabilityReadError::Unavailable)?;
        checked_any_write_boundary = true;
        let boundary_ok = crate::postgres::snapshot_matches_boundaries(
            create_entity,
            create_after_map,
            Uuid::nil(),
            &create_boundaries,
        )
        .map_err(|_| AvailabilityReadError::Unavailable)?;
        let disclosure_withholds = disclosure
            .withholds_record_before_allocation(create_after_map)
            .map_err(|_| AvailabilityReadError::Unavailable)?;
        let member = memberships_admit(
            tx,
            selected_profile,
            memberships,
            None,
            None,
            create_after_map,
        )
        .await?;
        if !boundary_ok || !member || disclosure_withholds {
            checked.push(AvailabilityStage::WriteBoundary);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                Some(&effects),
                &mut not_checked,
            );
            return Ok(Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::OutsideBoundary),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            });
        }
    }
    let boundary_unknown = skipped_secondary_write_boundary || create_write_boundary_skipped;
    if boundary_unknown {
        not_checked.insert(AvailabilityStage::WriteBoundary, NotCheckedReason::DryRun);
    } else if checked_any_write_boundary {
        checked.push(AvailabilityStage::WriteBoundary);
    }

    // 7. Never-run stages (only when applicable to the Action).
    populate_never_run_stages(
        &service.registry,
        action.action,
        entity,
        Some(&effects),
        &mut not_checked,
    );

    let unknown = boundary_unknown || guards_elsewhere;
    Ok(Availability {
        // The write may still be refused for access or by a guard on another
        // Record, so this is not a yes. A fact the caller may not read has
        // already answered `not-disclosed`.
        available: (!unknown).then_some(true),
        reason: unknown.then_some(AvailabilityReason::DryRun),
        code: None,
        label: None,
        observed_revision: Some(revision),
        checked,
        not_checked,
        missing_inputs: None,
    })
}

/// Evaluate the Plan of one dry run. A script runs on a blocking worker, so a
/// slow one does not hold up the requests that share this async worker.
async fn evaluate_plan_dry_run(
    action: &CompiledAction,
    input: &Map<String, Value>,
    evaluation_date: Option<time::Date>,
    deadline: std::time::Instant,
) -> Result<
    Result<ActionHandlerOutcome, crate::action_handler::ActionHandlerDiagnostic>,
    AvailabilityReadError,
> {
    if action.handler.is_none() {
        return Ok(crate::action_handler::evaluate_action_plan_dry_run(
            action,
            input,
            evaluation_date,
            deadline,
        ));
    }
    // The blocking worker owns only bounded inputs and compiled declarations.
    // It holds no database authority.
    let action = action.clone();
    let input = input.clone();
    tokio::task::spawn_blocking(move || {
        crate::action_handler::evaluate_action_plan_dry_run(
            &action,
            &input,
            evaluation_date,
            deadline,
        )
    })
    .await
    .map_err(|_| AvailabilityReadError::Unavailable)
}

fn apply_effect_mutations(
    entity: &CompiledEntity,
    mutations: &[CompiledPlanMutation],
    inputs: &Map<String, Value>,
    after_map: &mut Map<String, Value>,
    non_jsonb_presence: &mut BTreeMap<String, bool>,
) -> bool {
    let mut has_unresolved_from_effect = false;
    for mutation in mutations {
        match mutation {
            CompiledPlanMutation::Clear { field } => {
                after_map.insert(field.clone(), Value::Null);
                non_jsonb_presence.insert(field.clone(), false);
            }
            CompiledPlanMutation::Set { field, value } => {
                let resolved = match value {
                    CompiledPlanValue::FromSystem { .. } => {
                        has_unresolved_from_effect = true;
                        None
                    }
                    CompiledPlanValue::FromInputOrClear { input } => {
                        Some(inputs.get(input).cloned().unwrap_or(Value::Null))
                    }
                    CompiledPlanValue::Literal { value } => Some(value.clone()),
                    CompiledPlanValue::FromInput { input } => inputs.get(input).cloned(),
                    CompiledPlanValue::FromEffect { .. } => {
                        if entity.fields.get(field).is_some_and(|f| {
                            matches!(
                                f.field_type,
                                FieldTypeSource::Reference { .. } | FieldTypeSource::Uuid
                            )
                        }) {
                            Some(Value::String(DRY_RUN_EFFECT_PLACEHOLDER_UUID.to_owned()))
                        } else {
                            has_unresolved_from_effect = true;
                            None
                        }
                    }
                };
                if let Some(val) = resolved {
                    if entity.fields.get(field).is_some_and(is_non_jsonb_field) {
                        non_jsonb_presence.insert(field.clone(), !val.is_null());
                    } else {
                        after_map.insert(field.clone(), val);
                    }
                }
            }
        }
    }
    has_unresolved_from_effect
}

fn naive_date_to_time(date: chrono::NaiveDate) -> Option<time::Date> {
    use chrono::Datelike as _;
    let month = time::Month::try_from(date.month() as u8).ok()?;
    time::Date::from_calendar_date(date.year(), month, date.day() as u8).ok()
}

fn build_action_claims(
    context: &AuthorizedActionContext,
) -> Result<ActionClaimContext, Box<Response>> {
    ActionClaimContext::new(
        context.action_id().to_owned(),
        context.principal().to_owned(),
        context.selected_profile().to_owned(),
        context.purpose().map(str::to_owned),
        context.result_effects().clone(),
    )
    .map(|claims| {
        claims
            .with_target_memberships(context.target_memberships().clone())
            .with_audit_context(context.audit_context().cloned())
            .with_party_binding(context.party_binding().cloned())
    })
    .and_then(|claims| claims.with_verified_issuer(context.caller_issuer()))
    .and_then(|claims| match context.task_grant() {
        Some(binding) => claims.with_task_grant(binding.clone()),
        None => Ok(claims),
    })
    .map_err(|_| Box::new(unavailable()))
}

/// The claims that open one Record as the selected profile reads it.
/// `read_boundaries` are the row boundaries of the profile's Record grant,
/// never those of the Action's target, which may reach further.
fn build_read_claims(
    registry: &CompiledRegistry,
    context: &AuthorizedActionContext,
    entity: &CompiledEntity,
    read_boundaries: &[crate::postgres::RowBoundaryContext],
) -> Result<ClaimContext, Box<Response>> {
    ClaimContext::for_compiled(
        registry,
        &entity.id,
        Some(context.principal().to_owned()),
        context.selected_profile(),
        context.purpose().map(str::to_owned),
        read_boundaries.to_vec(),
    )
    .map(|claims| {
        claims
            .with_audit_context(context.audit_context().cloned())
            .with_party_binding(context.party_binding().cloned())
    })
    .and_then(|claims| claims.with_verified_issuer(context.caller_issuer()))
    .map_err(|_| Box::new(unavailable()))
}

/// The guard and boundary facts of one Record, read back through the ordinary
/// GET path under the selected profile.
pub(in crate::api) struct ObservedTarget {
    pub(in crate::api) revision: u64,
    pub(in crate::api) current: Map<String, Value>,
    /// The row boundaries of the profile's Record grant that admitted the read.
    pub(in crate::api) read_boundaries: Vec<crate::postgres::RowBoundaryContext>,
}

/// Re-read one target under the selected profile only, never the GET route's
/// default profile and never a combination of profiles. `Ok(None)` means the
/// profile cannot disclose every fact the guards and row boundaries need, or
/// has no ordinary GET route for the entity; the Record is then not probed.
/// A concealed error means the Record is outside the profile's boundaries now.
#[allow(clippy::too_many_arguments)]
pub(in crate::api) async fn observe_target(
    service: &HttpService,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    acting_for: Option<Uuid>,
    entity: &crate::model::CompiledEntity,
    record_id: &str,
    guard_fields: &BTreeSet<String>,
    boundaries: &[crate::postgres::RowBoundaryContext],
    memberships: &[crate::model::CompiledMembershipBoundary],
    correlation: &RequestCorrelation,
) -> Result<Option<ObservedTarget>, Response> {
    let target = &entity.id;
    let fields = guard_fields
        .iter()
        .cloned()
        .chain(
            boundaries
                .iter()
                .filter(|boundary| boundary.field() != entity.canonical_id.id)
                .map(|boundary| boundary.field().to_owned()),
        )
        // The canonical identifier is the row itself, not a readable field.
        .chain(
            memberships
                .iter()
                .flat_map(crate::model::CompiledMembershipBoundary::target_fields)
                .filter(|field| *field != entity.canonical_id.id)
                .map(str::to_owned),
        )
        .collect::<BTreeSet<_>>();
    let Some(route) = service
        .registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == *target && route.operation == Operation::Get)
    else {
        return Ok(None);
    };
    let mut options = QueryOptions::default();
    options.parsed.access_profile = Some(selected_profile.to_owned());
    let Ok(mut surface) = authorize_direct_route_mode(service, route, claims, &options, false)
    else {
        return Ok(None);
    };
    if !fields.is_subset(&surface.readable_fields) {
        // Do not even probe the record when any required fact is undisclosed.
        return Ok(None);
    }
    if let Err(binding) = surface.context.bind_access_attribution(entity, headers) {
        return Err(access_binding_refusal(binding));
    }
    if let Some(refusal) = field_encryption_refusal(service, entity) {
        return Err(refusal);
    }
    // A named party binds this read too: a Get grant that cannot be narrowed
    // to it refuses the request instead of observing the Record unnarrowed.
    if let Some(party) = acting_for {
        if !crate::acting_for::grant_supports_acting_for(
            &service.registry,
            crate::acting_for::record_target(surface.entity, surface.context.selected_profile()),
        ) {
            return Err(super::super::acting_for::acting_for_not_applicable());
        }
        surface.context = surface.context.with_acting_for(Some(party));
        super::super::acting_for::mark_acting_for_bound(party);
    }
    let read_boundaries = surface
        .context
        .row_boundaries()
        .iter()
        .map(crate::postgres::api_boundary)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unavailable())?;
    let membership_context =
        (!memberships.is_empty()).then(|| surface.context.clone().with_acting_for(acting_for));
    let read = service
        .records
        .get(RecordReadRequest {
            entity_id: target.clone(),
            operation_id: route.id.clone(),
            method: route.method,
            context: surface.context,
            selected_fields: fields.clone(),
            representation: CursorRepresentation::Json,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            geojson_next_link_prefix: None,
            kind: RecordReadKind::Get {
                id: record_id.to_owned(),
            },
            include_actions: None,
            maximum_records: 1,
            correlation: correlation.clone(),
        })
        .await
        .map_err(|error| match error {
            ReadServiceError::FieldEncryptionUnavailable => field_encryption_unavailable(),
            ReadServiceError::ActingForNotHeld => super::super::acting_for::acting_for_not_held(),
            _ => unavailable(),
        })?
        .ok_or_else(|| concealed(FailedCheck::Visibility))?;
    // Held bytes have already passed the ordinary GET terminal audit gate.
    let value: Value = serde_json::from_slice(read.body()).map_err(|_| unavailable())?;
    let data = value
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(unavailable)?;
    if data.get("recordId").and_then(Value::as_str) != Some(record_id) {
        return Err(unavailable());
    }
    let revision = data
        .get("revisionId")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(unavailable)?;
    let wire = data
        .get("domainData")
        .and_then(Value::as_object)
        .ok_or_else(unavailable)?;
    let required_boundary_fields = boundaries
        .iter()
        .filter(|boundary| boundary.field() != entity.canonical_id.id)
        .map(|boundary| boundary.field().to_owned())
        .chain(
            memberships
                .iter()
                .flat_map(crate::model::CompiledMembershipBoundary::target_fields)
                .filter(|field| *field != entity.canonical_id.id)
                .map(str::to_owned),
        )
        .collect::<BTreeSet<_>>();
    let mut current = Map::new();
    for field_id in &fields {
        let field = entity.fields.get(field_id).ok_or_else(unavailable)?;
        let api_name =
            crate::postgres::compiled_api_name(entity, field_id).ok_or_else(unavailable)?;
        if let Some(value) = wire.get(api_name) {
            current.insert(field_id.clone(), value.clone());
        } else if field.required && required_boundary_fields.contains(field_id) {
            // Only fail closed if a row-boundary or membership field is missing.
            // A required guard field withheld by dynamic `fields` disclosure must
            // flow into `observe_target_guards_and_row` to answer `not-disclosed`.
            return Err(unavailable());
        }
    }
    if !crate::postgres::snapshot_matches_boundaries(
        entity,
        &current,
        Uuid::parse_str(record_id).map_err(|_| unavailable())?,
        boundaries,
    )
    .map_err(|_| unavailable())?
    {
        return Err(concealed(FailedCheck::RowBoundary));
    }
    if let Some(context) = &membership_context {
        let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
        let observation = mutations
            .observe_action_target_membership(
                context,
                entity,
                Uuid::parse_str(record_id).map_err(|_| unavailable())?,
                i64::try_from(revision).map_err(|_| unavailable())?,
                memberships,
                &fields,
            )
            .await
            .map_err(|_| unavailable())?;
        match observation {
            ActionTargetMembershipObservation::Authorized => {}
            ActionTargetMembershipObservation::OutsideBoundary => {
                return Err(concealed(FailedCheck::Membership));
            }
            ActionTargetMembershipObservation::ActingForNotHeld => {
                return Err(super::super::acting_for::acting_for_not_held());
            }
            ActionTargetMembershipObservation::Withheld => return Ok(None),
            ActionTargetMembershipObservation::Missing => {
                return Err(concealed(FailedCheck::Visibility));
            }
        }
    }
    Ok(Some(ObservedTarget {
        revision,
        current,
        read_boundaries,
    }))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn observe_mock_in_memory(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    entity: &CompiledEntity,
    all_guards: &[&CompiledCommitGuard],
    runnable_guards: &[&CompiledCommitGuard],
    missing_inputs: &BTreeSet<String>,
    observed: &ObservedTarget,
    input: &Map<String, Value>,
    target_input: &str,
    boundaries: &[crate::postgres::RowBoundaryContext],
    record_uuid: Uuid,
    now: time::OffsetDateTime,
    mode: ObserveMode,
) -> Availability {
    let mut checked = vec![AvailabilityStage::Authority];
    let mut not_checked = BTreeMap::new();
    let revision = observed.revision;
    let guards_elsewhere = has_value_guards_elsewhere(action.action, target_input);

    if !all_guards.is_empty() {
        for guard in runnable_guards {
            if !crate::commit_guard::guard_matches(
                guard,
                input,
                &observed.current,
                &service.registry,
                now,
            ) {
                checked.push(AvailabilityStage::Guards);
                populate_skipped_stages(
                    &service.registry,
                    action.action,
                    &action.context,
                    entity,
                    None,
                    mode,
                    &mut not_checked,
                    NotCheckedReason::EarlierRefusal,
                    false,
                );
                return Availability {
                    available: Some(false),
                    reason: Some(AvailabilityReason::GuardNotSatisfied),
                    code: guard.reason.clone(),
                    label: guard.label.clone(),
                    observed_revision: Some(revision),
                    checked,
                    not_checked,
                    missing_inputs: None,
                };
            }
        }
        if !missing_inputs.is_empty() {
            not_checked.insert(AvailabilityStage::Guards, NotCheckedReason::InputRequired);
            if mode == ObserveMode::GuardsOnly {
                populate_skipped_stages(
                    &service.registry,
                    action.action,
                    &action.context,
                    entity,
                    None,
                    mode,
                    &mut not_checked,
                    NotCheckedReason::DryRun,
                    false,
                );
                return Availability {
                    available: None,
                    reason: Some(AvailabilityReason::InputRequired),
                    code: None,
                    label: None,
                    observed_revision: Some(revision),
                    checked,
                    not_checked,
                    missing_inputs: Some(missing_inputs.clone()),
                };
            }
        } else if !guards_elsewhere {
            checked.push(AvailabilityStage::Guards);
        }
    }
    if guards_elsewhere {
        not_checked
            .entry(AvailabilityStage::Guards)
            .or_insert(NotCheckedReason::DryRun);
    }

    if mode == ObserveMode::GuardsOnly {
        populate_skipped_stages(
            &service.registry,
            action.action,
            &action.context,
            entity,
            None,
            mode,
            &mut not_checked,
            NotCheckedReason::DryRun,
            false,
        );
        return Availability {
            available: (!guards_elsewhere).then_some(true),
            reason: guards_elsewhere.then_some(AvailabilityReason::DryRun),
            code: None,
            label: None,
            observed_revision: Some(revision),
            checked,
            not_checked,
            missing_inputs: None,
        };
    }

    let mut all_missing = missing_inputs.clone();
    for declared in &action.action.inputs {
        if declared.required && input.get(&declared.id).is_none_or(Value::is_null) {
            all_missing.insert(declared.api_name.clone());
        }
    }
    if !all_missing.is_empty() {
        if action_has_input_rules(action.action) {
            not_checked.insert(
                AvailabilityStage::InputRules,
                NotCheckedReason::InputRequired,
            );
        }
        not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::InputRequired);
        let targets = action_target_entities(&service.registry, action.action, entity, None);
        if targets.iter().any(|t| entity_has_record_rules(t)) {
            not_checked.insert(
                AvailabilityStage::RecordRules,
                NotCheckedReason::InputRequired,
            );
        }
        if targets.iter().any(|t| {
            action_has_write_boundary(&action.context, t, action.context.selected_profile())
        }) {
            not_checked.insert(
                AvailabilityStage::WriteBoundary,
                NotCheckedReason::InputRequired,
            );
        }
        populate_never_run_stages(
            &service.registry,
            action.action,
            entity,
            None,
            &mut not_checked,
        );
        return Availability {
            available: None,
            reason: Some(AvailabilityReason::InputRequired),
            code: None,
            label: None,
            observed_revision: Some(revision),
            checked,
            not_checked,
            missing_inputs: Some(all_missing),
        };
    }

    if action_has_input_rules(action.action) {
        let disclose_derived = crate::mutation::action_profile_discloses_derived_rules(
            &service.registry,
            action.action,
            action.context.selected_profile(),
        );
        if crate::mutation::check_action_input_field_rules(
            action.action,
            &service.registry,
            input,
            now,
            disclose_derived,
        )
        .is_err()
        {
            checked.push(AvailabilityStage::InputRules);
            not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::EarlierRefusal);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::InputRuleFailed),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            };
        }
        checked.push(AvailabilityStage::InputRules);
    }

    let evaluation_date =
        crate::predicate::registry_local_date(&service.registry, now).and_then(naive_date_to_time);
    let deadline = std::time::Instant::now() + DRY_RUN_PLAN_BUDGET;
    let effects = match crate::action_handler::evaluate_action_plan_dry_run(
        action.action,
        input,
        evaluation_date,
        deadline,
    ) {
        Ok(ActionHandlerOutcome::Effects(effects)) => {
            checked.push(AvailabilityStage::Plan);
            effects
        }
        Ok(ActionHandlerOutcome::Refusal(refusal)) => {
            checked.push(AvailabilityStage::Plan);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::PlanRefused),
                code: Some(refusal.code),
                label: Some(refusal.label),
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            };
        }
        Err(diagnostic) if diagnostic.kind == ActionHandlerError::DryRunExternalCall => {
            not_checked.insert(AvailabilityStage::Plan, NotCheckedReason::ExternalCall);
            not_checked.insert(AvailabilityStage::Evidence, NotCheckedReason::ExternalCall);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Availability {
                available: None,
                reason: Some(AvailabilityReason::ExternalCall),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            };
        }
        Err(_) => {
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                None,
                &mut not_checked,
            );
            return Availability {
                available: None,
                reason: Some(AvailabilityReason::NotDisclosed),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            };
        }
    };

    let mut candidate_for_primary = observed.current.clone();
    for effect in &effects {
        if matches!(
            &effect.target.binding,
            CompiledPlanTargetBinding::Existing { input: eff_input } if eff_input == target_input
        ) {
            if let Some(target_entity) = service.registry.entities().get(&effect.target.entity_id) {
                let mut dummy_presence = BTreeMap::new();
                apply_effect_mutations(
                    target_entity,
                    &effect.mutations,
                    input,
                    &mut candidate_for_primary,
                    &mut dummy_presence,
                );
            }
        }
    }

    // Only PostgreSQL can answer a membership or read another Record, so this
    // observer answers null for them, never yes.
    let profile = action.context.selected_profile();
    let boundary_unknown = !target_membership(&action.context, entity).is_empty()
        || effects.iter().any(|effect| {
            !matches!(
                &effect.target.binding,
                CompiledPlanTargetBinding::Existing { input } if input == target_input
            ) && service
                .registry
                .entities()
                .get(&effect.target.entity_id)
                .is_some_and(|target| action_has_write_boundary(&action.context, target, profile))
        });
    if action_has_write_boundary(&action.context, entity, profile) {
        let boundary_ok = crate::postgres::snapshot_matches_boundaries(
            entity,
            &candidate_for_primary,
            record_uuid,
            boundaries,
        )
        .unwrap_or(false);
        let disclosure_withholds =
            crate::disclosure::plan(entity, action.context.selected_profile())
                .withholds_record(&candidate_for_primary)
                .unwrap_or(true);
        if !boundary_ok || disclosure_withholds {
            checked.push(AvailabilityStage::WriteBoundary);
            populate_never_run_stages(
                &service.registry,
                action.action,
                entity,
                Some(&effects),
                &mut not_checked,
            );
            return Availability {
                available: Some(false),
                reason: Some(AvailabilityReason::OutsideBoundary),
                code: None,
                label: None,
                observed_revision: Some(revision),
                checked,
                not_checked,
                missing_inputs: None,
            };
        }
        if !boundary_unknown {
            checked.push(AvailabilityStage::WriteBoundary);
        }
    }
    if boundary_unknown {
        not_checked.insert(AvailabilityStage::WriteBoundary, NotCheckedReason::DryRun);
    }

    populate_never_run_stages(
        &service.registry,
        action.action,
        entity,
        Some(&effects),
        &mut not_checked,
    );
    let unknown = boundary_unknown || guards_elsewhere;
    Availability {
        available: (!unknown).then_some(true),
        reason: unknown.then_some(AvailabilityReason::DryRun),
        code: None,
        label: None,
        observed_revision: Some(revision),
        checked,
        not_checked,
        missing_inputs: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scripted_plan_waits_for_a_blocking_worker_instead_of_the_async_one() {
        use std::future::Future as _;

        let mut project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../tests/fixtures/fixed-optional-action-input.yaml"
        ))
        .unwrap();
        project.functions.push(
            serde_json::from_value(json!({
                "id": "create-entry-plan", "runtime": "rhai", "source": "handlers/create-entry.rhai",
                "entrypoint": "plan", "abi": "registry.action-plan/v1"
            }))
            .unwrap(),
        );
        project.actions[0].plan = serde_json::from_value(json!({
            "type": "scripted", "actionPlan": "create-entry-plan", "inputs": ["label"],
            "writes": [{"id": "created", "target": {"recordType": "entry"}, "operation": "create", "fields": ["label"]}]
        }))
        .unwrap();
        let registry = crate::compiler::compile_project_with_assets(
            &project,
            &[],
            &[crate::contract::ModuleAssetSource {
                module: None,
                path: "handlers/create-entry.rhai".to_owned(),
                bytes: br#"fn plan(ctx) { #{effects:[#{id:"created",set:#{label:"planned"}}]} }"#
                    .to_vec(),
            }],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let action = &registry.actions().actions[0];
        let input = Map::from_iter([("label".to_owned(), json!("synthetic"))]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, held) = std::sync::mpsc::channel::<()>();
            let occupied = tokio::task::spawn_blocking(move || held.recv());
            let mut plan = std::pin::pin!(evaluate_plan_dry_run(
                action,
                &input,
                None,
                std::time::Instant::now() + std::time::Duration::from_secs(60),
            ));
            let waits = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(plan.as_mut().poll(cx).is_pending())
            })
            .await;
            assert!(waits, "the script ran on the async worker");
            release.send(()).unwrap();
            occupied.await.unwrap().unwrap();
            let outcome = plan.await.unwrap().unwrap();
            let ActionHandlerOutcome::Effects(effects) = outcome else {
                panic!("the script plans one effect: {outcome:?}");
            };
            assert_eq!(effects.len(), 1);
            assert_eq!(effects[0].id, "created");
        });
    }

    #[test]
    fn a_satisfied_guard_label_rides_only_beside_its_reason() {
        let labelled = Availability {
            available: Some(false),
            reason: Some(AvailabilityReason::GuardNotSatisfied),
            code: Some("not-submitted".into()),
            label: Some("Only a submitted application can be approved.".into()),
            observed_revision: Some(3),
            checked: vec![AvailabilityStage::Authority, AvailabilityStage::Guards],
            not_checked: BTreeMap::from([(
                AvailabilityStage::Plan,
                NotCheckedReason::EarlierRefusal,
            )]),
            missing_inputs: None,
        };
        assert_eq!(
            labelled.value(),
            json!({
                "available": false,
                "reason": "guard-not-satisfied",
                "code": "not-submitted",
                "label": "Only a submitted application can be approved.",
                "observedRevision": 3,
                "checked": ["authority", "guards"],
                "notChecked": {"plan": "earlier-refusal"},
            })
        );
        let unlabelled = Availability {
            label: None,
            ..labelled.clone()
        };
        assert!(unlabelled.value().get("label").is_none());
        let orphan = Availability {
            code: None,
            label: Some("A label without its reason.".into()),
            ..labelled
        };
        assert!(orphan.value().get("label").is_none());
        let not_disclosed = Availability {
            available: None,
            reason: Some(AvailabilityReason::NotDisclosed),
            code: Some("should-not-leak".into()),
            label: Some("Should not leak.".into()),
            observed_revision: None,
            checked: vec![AvailabilityStage::Authority],
            not_checked: BTreeMap::from([(
                AvailabilityStage::Guards,
                NotCheckedReason::NotDisclosed,
            )]),
            missing_inputs: None,
        };
        let value = not_disclosed.value();
        let obj = value.as_object().unwrap();
        assert!(!obj.contains_key("code"));
        assert!(!obj.contains_key("label"));
        assert!(!obj.contains_key("recovery"));
        assert!(!obj.contains_key("guardReason"));
        assert!(!obj.contains_key("guardLabel"));
        let satisfied = Availability {
            available: Some(true),
            reason: None,
            code: None,
            label: None,
            observed_revision: Some(7),
            checked: vec![AvailabilityStage::Authority, AvailabilityStage::Plan],
            not_checked: BTreeMap::new(),
            missing_inputs: None,
        };
        let satisfied_value = satisfied.value();
        assert!(satisfied_value.get("reason").is_none());
        assert!(satisfied_value.get("missingInputs").is_none());
        assert_eq!(satisfied_value["available"], json!(true));
        assert_eq!(satisfied_value["observedRevision"], json!(7));
        let input_req = Availability {
            available: None,
            reason: Some(AvailabilityReason::InputRequired),
            code: None,
            label: None,
            observed_revision: Some(4),
            checked: vec![AvailabilityStage::Authority],
            not_checked: BTreeMap::from([(
                AvailabilityStage::Plan,
                NotCheckedReason::InputRequired,
            )]),
            missing_inputs: Some(BTreeSet::from(["newLabel".to_owned()])),
        };
        assert_eq!(input_req.value()["missingInputs"], json!(["newLabel"]));
    }
}
