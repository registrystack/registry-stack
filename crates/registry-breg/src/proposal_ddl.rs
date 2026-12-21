// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL policies for the engine-owned Proposal path. The same compiled
//! Action ceiling drives preparation, inspection, and frozen application.

use super::*;
use crate::model::{CompiledActionExecution, ProposalOperation};

const CONTEXT: &str =
    "NULLIF(current_setting('registry.proposal_target_context', true), '')::jsonb";
const CTX_FROM: &str =
    "SELECT NULLIF(current_setting('registry.proposal_target_context', true), '')::jsonb AS ctx";
const LEADING_CTX_GUARD: &str =
    "NULLIF(current_setting('registry.proposal_target_context', true), '') IS NOT NULL";

pub(super) fn target_policies(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
    locks: MembershipLocks,
) -> Vec<DdlPolicy> {
    if locks == MembershipLocks::V058 {
        return legacy_target_policies(entity, actions);
    }
    let mut result = Vec::new();
    for action in &actions.actions {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        #[allow(clippy::type_complexity)]
        let mut grouped_reads: BTreeMap<
            (
                String,
                Option<&'static str>,
                BTreeSet<String>,
                Vec<crate::contract::RowBoundarySource>,
                Vec<(
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                )>,
            ),
            (
                Vec<crate::model::CompiledMembershipBoundary>,
                BTreeSet<(&'static str, &'static str)>,
            ),
        > = BTreeMap::new();
        let membership_key = |boundaries: &[crate::model::CompiledMembershipBoundary]| {
            boundaries
                .iter()
                .map(|b| {
                    (
                        b.field.clone(),
                        b.membership_entity.clone(),
                        b.membership_table.clone(),
                        b.membership_key_column.clone(),
                        b.principal_column.clone(),
                        b.active_column.clone(),
                        b.valid_from_column.clone(),
                        b.valid_until_column.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        for grant in &action.permissions {
            if !grant.operations.contains(&Operation::Start) {
                continue;
            }
            let Some(target) = grant
                .targets
                .iter()
                .find(|target| target.entity_id == entity.id)
            else {
                continue;
            };
            grouped_reads
                .entry((
                    grant.profile_id.clone(),
                    None,
                    grant.required_purposes.clone(),
                    target.row_boundaries.clone(),
                    membership_key(&target.membership_boundaries),
                ))
                .or_insert_with(|| (target.membership_boundaries.clone(), BTreeSet::new()))
                .1
                .insert(("preparation", "start"));
        }
        for grant in &proposal.permissions {
            let Some(target) = grant
                .targets
                .iter()
                .find(|target| target.entity_id == entity.id)
            else {
                continue;
            };
            let party = party_qualifier(grant, &proposal.permissions);
            let mut apply_start = None;
            for operation in &grant.operations {
                let name = match operation {
                    ProposalOperation::Get => "get",
                    ProposalOperation::List => "list",
                    ProposalOperation::Edit => "edit",
                    ProposalOperation::Add => "add",
                    ProposalOperation::Answer => "answer",
                    ProposalOperation::Submit => "submit",
                    ProposalOperation::Revise => "revise",
                    ProposalOperation::Rebase => "rebase",
                    ProposalOperation::Retry => "retry",
                    ProposalOperation::Cancel => "cancel",
                    ProposalOperation::Apply => "apply",
                    ProposalOperation::GetReviewContext => "get-review-context",
                    ProposalOperation::GetTaskGrantContext => "get-task-grant-context",
                    ProposalOperation::GetReviewStatus => "get-review-status",
                    ProposalOperation::Message => "message",
                    ProposalOperation::GetApplicationActor => continue,
                };
                let pairs = &mut grouped_reads
                    .entry((
                        grant.profile_id.clone(),
                        party,
                        grant.required_purposes.clone(),
                        target.row_boundaries.clone(),
                        membership_key(&target.membership_boundaries),
                    ))
                    .or_insert_with(|| (target.membership_boundaries.clone(), BTreeSet::new()))
                    .1;
                pairs.insert(("inspection", name));
                if matches!(
                    operation,
                    ProposalOperation::Edit | ProposalOperation::Submit | ProposalOperation::Rebase
                ) {
                    pairs.insert(("preparation", name));
                }
                if *operation == ProposalOperation::Apply {
                    apply_start = Some(result.len());
                    add_application_policies(
                        &mut result,
                        entity,
                        action,
                        &grant.profile_id,
                        party,
                        &grant.required_purposes,
                        &target.row_boundaries,
                        locks,
                    );
                }
            }
            if let Some(first_policy) = apply_start {
                crate::membership::append_target_probes(
                    entity,
                    &grant.profile_id,
                    &target.membership_boundaries,
                    &mut result[first_policy..],
                );
            }
        }
        for ((profile, party, purposes, boundaries, _), (membership_boundaries, pairs)) in
            grouped_reads
        {
            let first_policy = result.len();
            add_grouped_read_policies(
                &mut result,
                entity,
                action,
                &profile,
                party,
                &purposes,
                &boundaries,
                &pairs,
                locks,
            );
            crate::membership::append_target_probes(
                entity,
                &profile,
                &membership_boundaries,
                &mut result[first_policy..],
            );
        }
        if let Some(grant) = &proposal.system_apply_grant {
            add_system_policies(&mut result, entity, action, grant, locks, true);
        }
    }
    result
}

/// Ungrouped Proposal target policies matching the pre-role-scoped v0.58-v0.60
/// policy names and role targets. Used when verifying a legacy database before
/// activation replaces them with grouped role-scoped policies.
pub(super) fn legacy_target_policies(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
) -> Vec<DdlPolicy> {
    let mut result = Vec::new();
    let applies_to = ordinary_policy_role(entity);
    for action in &actions.actions {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        for grant in &action.permissions {
            if !grant.operations.contains(&Operation::Start)
                || !grant
                    .targets
                    .iter()
                    .any(|target| target.entity_id == entity.id)
            {
                continue;
            }
            let first_policy = result.len();
            push_legacy_read_pair(
                &mut result,
                action,
                entity,
                &grant.profile_id,
                None,
                "preparation",
                "start",
                &applies_to,
            );
            if let Some(target) = grant
                .targets
                .iter()
                .find(|target| target.entity_id == entity.id)
            {
                crate::membership::append_target_probes(
                    entity,
                    &grant.profile_id,
                    &target.membership_boundaries,
                    &mut result[first_policy..],
                );
            }
        }
        for grant in &proposal.permissions {
            let Some(target) = grant
                .targets
                .iter()
                .find(|target| target.entity_id == entity.id)
            else {
                continue;
            };
            let party = party_qualifier(grant, &proposal.permissions);
            let first_policy = result.len();
            for operation in &grant.operations {
                let name = match operation {
                    ProposalOperation::Get => "get",
                    ProposalOperation::List => "list",
                    ProposalOperation::Edit => "edit",
                    ProposalOperation::Add => "add",
                    ProposalOperation::Answer => "answer",
                    ProposalOperation::Submit => "submit",
                    ProposalOperation::Revise => "revise",
                    ProposalOperation::Rebase => "rebase",
                    ProposalOperation::Retry => "retry",
                    ProposalOperation::Cancel => "cancel",
                    ProposalOperation::Apply => "apply",
                    ProposalOperation::GetReviewContext => "get-review-context",
                    ProposalOperation::GetTaskGrantContext => "get-task-grant-context",
                    ProposalOperation::GetReviewStatus => "get-review-status",
                    ProposalOperation::Message => "message",
                    ProposalOperation::GetApplicationActor => continue,
                };
                push_legacy_read_pair(
                    &mut result,
                    action,
                    entity,
                    &grant.profile_id,
                    party,
                    "inspection",
                    name,
                    &applies_to,
                );
                if matches!(
                    operation,
                    ProposalOperation::Edit | ProposalOperation::Submit | ProposalOperation::Rebase
                ) {
                    push_legacy_read_pair(
                        &mut result,
                        action,
                        entity,
                        &grant.profile_id,
                        party,
                        "preparation",
                        name,
                        &applies_to,
                    );
                }
                if *operation == ProposalOperation::Apply {
                    add_application_policies(
                        &mut result,
                        entity,
                        action,
                        &grant.profile_id,
                        party,
                        &grant.required_purposes,
                        &target.row_boundaries,
                        MembershipLocks::V058,
                    );
                }
            }
            crate::membership::append_target_probes(
                entity,
                &grant.profile_id,
                &target.membership_boundaries,
                &mut result[first_policy..],
            );
        }
        if let Some(grant) = &proposal.system_apply_grant {
            add_system_policies(
                &mut result,
                entity,
                action,
                grant,
                MembershipLocks::V058,
                false,
            );
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn push_legacy_read_pair(
    result: &mut Vec<DdlPolicy>,
    action: &CompiledAction,
    entity: &CompiledEntity,
    profile: &str,
    party: Option<&str>,
    phase: &str,
    authority_operation: &str,
    applies_to: &DdlPolicyRole,
) {
    result.push(DdlPolicy {
        permissive: true,
        name: policy_name(
            action,
            entity,
            profile,
            party,
            phase,
            authority_operation,
            PolicyCommand::Select,
        ),
        command: PolicyCommand::Select,
        access_profile: profile.to_owned(),
        applies_to: applies_to.clone(),
        using_expression: Some("false".to_owned()),
        check_expression: None,
    });
    result.push(DdlPolicy {
        permissive: true,
        name: policy_name(
            action,
            entity,
            profile,
            party,
            phase,
            authority_operation,
            PolicyCommand::Update,
        ),
        command: PolicyCommand::Update,
        access_profile: profile.to_owned(),
        applies_to: applies_to.clone(),
        using_expression: Some("false".to_owned()),
        check_expression: Some("false".to_owned()),
    });
}

/// The party a grant's policies are qualified by. A profile's owner and
/// subject entries may bound the same target differently, so once a profile
/// holds a subject entry each of its party entries gets its own policies,
/// matched against the party the runtime admitted. Every other grant keeps
/// its unqualified policies and names.
pub(crate) fn party_qualifier(
    grant: &crate::model::CompiledProposalPermission,
    permissions: &[crate::model::CompiledProposalPermission],
) -> Option<&'static str> {
    use crate::model::ProposalParty;
    let qualified = permissions.iter().any(|entry| {
        entry.profile_id == grant.profile_id && entry.party == Some(ProposalParty::Subject)
    });
    match grant.party {
        Some(ProposalParty::Owner) if qualified => Some("owner"),
        Some(ProposalParty::Subject) => Some("subject"),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn common_expression(
    entity: &CompiledEntity,
    action: &CompiledAction,
    profile: &str,
    party: Option<&str>,
    purposes: &BTreeSet<String>,
    boundaries: &[crate::contract::RowBoundarySource],
    phase_op_check: &str,
    extra_ctx_checks: &[String],
) -> String {
    let ctx = "_ctx.ctx";
    let mut checks = vec![
        format!("jsonb_typeof({ctx}) = 'object'"),
        format!("{ctx} ->> 'version' = '1'"),
        format!("{ctx} ->> 'actorKind' = 'caller'"),
        format!("{ctx} ->> 'actionId' = {}", quote_literal(&action.id)),
        format!(
            "{ctx} ->> 'actionRevision' = {}",
            quote_literal(&action.definition_revision)
        ),
        phase_op_check.to_owned(),
        format!(
            "{ctx} ->> 'selectedAccessProfile' = {}",
            quote_literal(profile)
        ),
        format!(
            "{ctx} ->> 'selectedAccessProfile' = NULLIF(current_setting('registry.access_profile', true), '')"
        ),
        format!(
            "{ctx} ->> 'principal' = NULLIF(current_setting('registry.principal', true), '')"
        ),
        "NULLIF(current_setting('registry.principal', true), '') IS NOT NULL".to_owned(),
        format!(
            "({ctx} ->> 'purpose') IS NOT DISTINCT FROM NULLIF(current_setting('registry.purpose', true), '')"
        ),
        format!(
            "{ctx} ->> 'targetEntityId' = {}",
            quote_literal(&entity.id)
        ),
        format!("({ctx} ->> 'proposalId') ~* {UUID_REGEX}"),
        format!("(CASE WHEN ({ctx} ->> 'submissionVersion') ~ '^[0-9]{{1,10}}$' THEN ({ctx} ->> 'submissionVersion')::bigint END) BETWEEN 1 AND 4294967295"),
    ];
    if let Some(party) = party {
        checks.push(format!("{ctx} ->> 'party' = {}", quote_literal(party)));
    }
    if !purposes.is_empty() {
        checks.push(format!(
            "NULLIF(current_setting('registry.purpose', true), '') IN ({})",
            purposes
                .iter()
                .map(|purpose| quote_literal(purpose))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    checks.extend(row_boundary_context_checks(
        &format!("({ctx} -> 'rowBoundaries')"),
        boundaries,
    ));
    checks.extend(extra_ctx_checks.iter().cloned());
    let mut parts = vec![
        LEADING_CTX_GUARD.to_owned(),
        format!(
            "(SELECT COALESCE(({}), false) FROM ({CTX_FROM}) AS _ctx)",
            checks.join(" AND ")
        ),
        uuid_equality_scalar(
            RECORD_ID_COLUMN,
            CTX_FROM,
            "_ctx.ctx ->> 'targetRecordId'",
            Some("jsonb_typeof(_ctx.ctx) = 'object'"),
        ),
        "record_lifecycle = 'active'".to_owned(),
    ];
    parts.extend(row_boundary_value_predicates(
        CTX_FROM,
        "(_ctx.ctx -> 'rowBoundaries')",
        entity,
        boundaries,
        None,
        Some("jsonb_typeof(_ctx.ctx) = 'object'"),
    ));
    parts.join(" AND ")
}

#[allow(clippy::too_many_arguments)]
fn add_grouped_read_policies(
    result: &mut Vec<DdlPolicy>,
    entity: &CompiledEntity,
    action: &CompiledAction,
    profile: &str,
    party: Option<&str>,
    purposes: &BTreeSet<String>,
    boundaries: &[crate::contract::RowBoundarySource],
    pairs: &BTreeSet<(&'static str, &'static str)>,
    locks: MembershipLocks,
) {
    let phase_op_check = if pairs.len() == 1 {
        let (phase, op) = pairs.iter().next().expect("single pair");
        format!(
            "_ctx.ctx ->> 'phase' = {} AND _ctx.ctx ->> 'authorityOperation' = {}",
            quote_literal(phase),
            quote_literal(op)
        )
    } else {
        let tuples = pairs
            .iter()
            .map(|(phase, op)| format!("({}, {})", quote_literal(phase), quote_literal(op)))
            .collect::<Vec<_>>()
            .join(", ");
        format!("(_ctx.ctx ->> 'phase', _ctx.ctx ->> 'authorityOperation') IN ({tuples})")
    };
    let expression = common_expression(
        entity,
        action,
        profile,
        party,
        purposes,
        boundaries,
        &phase_op_check,
        &["_ctx.ctx ->> 'operation' = 'get'".to_owned()],
    );
    let applies_to = proposal_policy_role(entity, profile, locks);
    result.push(DdlPolicy {
        permissive: true,
        name: grouped_policy_name(action, entity, profile, party, pairs, PolicyCommand::Select),
        command: PolicyCommand::Select,
        access_profile: profile.to_owned(),
        applies_to: applies_to.clone(),
        using_expression: Some(expression.clone()),
        check_expression: None,
    });
    // PostgreSQL requires UPDATE permission for a row lock. This policy can
    // only lock the authorized row; it can never write through the read path.
    result.push(DdlPolicy {
        permissive: true,
        name: grouped_policy_name(action, entity, profile, party, pairs, PolicyCommand::Update),
        command: PolicyCommand::Update,
        access_profile: profile.to_owned(),
        applies_to,
        using_expression: Some(expression),
        check_expression: Some("false".to_owned()),
    });
}

#[allow(clippy::too_many_arguments)]
fn add_application_policies(
    result: &mut Vec<DdlPolicy>,
    entity: &CompiledEntity,
    action: &CompiledAction,
    profile: &str,
    party: Option<&str>,
    purposes: &BTreeSet<String>,
    boundaries: &[crate::contract::RowBoundarySource],
    locks: MembershipLocks,
) {
    let phase_op =
        "_ctx.ctx ->> 'phase' = 'application' AND _ctx.ctx ->> 'authorityOperation' = 'apply'";
    let read_base = common_expression(
        entity,
        action,
        profile,
        party,
        purposes,
        boundaries,
        phase_op,
        &["_ctx.ctx ->> 'operation' = 'get'".to_owned()],
    );
    let read = format!(
        "({read_base}) AND ({})",
        frozen_read_target_expression(false)
    );
    let applies_to = proposal_policy_role(entity, profile, locks);
    result.push(DdlPolicy {
        permissive: true,
        name: policy_name(
            action,
            entity,
            profile,
            party,
            "application",
            "get",
            PolicyCommand::Select,
        ),
        command: PolicyCommand::Select,
        access_profile: profile.to_owned(),
        applies_to: applies_to.clone(),
        using_expression: Some(read.clone()),
        check_expression: None,
    });
    result.push(DdlPolicy {
        permissive: true,
        name: policy_name(
            action,
            entity,
            profile,
            party,
            "application",
            "get",
            PolicyCommand::Update,
        ),
        command: PolicyCommand::Update,
        access_profile: profile.to_owned(),
        applies_to: applies_to.clone(),
        using_expression: Some(read),
        check_expression: Some("false".to_owned()),
    });
    for operation in [Operation::Create, Operation::Patch] {
        let fields = caller_write_fields(entity, action, operation);
        if fields.is_empty() {
            continue;
        }
        let fields_json =
            serde_json::to_string(&fields).expect("compiled field identifiers serialize");
        let extra = [
            format!(
                "_ctx.ctx ->> 'operation' = {}",
                quote_literal(operation_name(operation))
            ),
            "jsonb_typeof(_ctx.ctx -> 'fields') = 'array'".to_owned(),
            format!(
                "(_ctx.ctx -> 'fields') <@ {}::jsonb",
                quote_literal(&fields_json)
            ),
        ];
        let base = common_expression(
            entity, action, profile, party, purposes, boundaries, phase_op, &extra,
        );
        let frozen = frozen_target_expression(operation);
        let bounded = format!("({base}) AND ({frozen})");
        let suffix = operation_name(operation);
        result.push(DdlPolicy {
            permissive: true,
            name: policy_name(
                action,
                entity,
                profile,
                party,
                "application",
                suffix,
                PolicyCommand::Select,
            ),
            command: PolicyCommand::Select,
            access_profile: profile.to_owned(),
            applies_to: applies_to.clone(),
            using_expression: Some(bounded.clone()),
            check_expression: None,
        });
        let command = if operation == Operation::Create {
            PolicyCommand::Insert
        } else {
            PolicyCommand::Update
        };
        let expected_revision = bigint_value_scalar(
            CTX_FROM,
            "_ctx.ctx ->> 'expectedRevision'",
            Some("jsonb_typeof(_ctx.ctx) = 'object'"),
        );
        result.push(DdlPolicy {
            permissive: true,
            name: policy_name(
                action,
                entity,
                profile,
                party,
                "application",
                suffix,
                command,
            ),
            command,
            access_profile: profile.to_owned(),
            applies_to: applies_to.clone(),
            using_expression: (operation == Operation::Patch)
                .then(|| format!("({bounded}) AND record_revision = {expected_revision}")),
            check_expression: Some(bounded),
        });
    }
}

/// The fields a caller's Apply of `action` may write on `entity` with
/// `operation`: what its fixed effects set or clear and its Function's write
/// ceilings name, with the generated fields of a created Record. The
/// application row policies bound writes by this set, and activation checks
/// frozen work against it before carrying it.
pub(crate) fn caller_write_fields(
    entity: &CompiledEntity,
    action: &CompiledAction,
    operation: Operation,
) -> BTreeSet<String> {
    let mut fields = BTreeSet::new();
    let mut targets_operation = false;
    for effect in &action.effects {
        if effect.target.entity_id == entity.id && effect.operation == operation {
            targets_operation = true;
            fields.extend(effect.mutations.iter().map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                    field.clone()
                }
            }));
        }
    }
    if let Some(function) = &action.handler {
        for write in &function.writes {
            if write.ceiling.target_entity_id == entity.id && write.ceiling.operation == operation {
                targets_operation = true;
                fields.extend(write.ceiling.fields.iter().cloned());
            }
        }
    }
    if operation == Operation::Create && targets_operation {
        fields.extend(entity.generated_fields().map(|field| field.id.clone()));
    }
    fields
}

/// The condition that carry ledger row `c` binds the exact submission frozen
/// in `frozen` under the Action revision `frozen_revision`.
pub(crate) fn ledger_row_sql(frozen: &str, frozen_revision: &str) -> String {
    format!(
        "c.action_id={frozen}.action_id AND c.proposal_id={frozen}.proposal_id
                AND c.submission_version={frozen}.submission_version AND c.effect_digest={frozen}.effect_digest
                AND c.frozen_action_revision={frozen_revision}"
    )
}

/// The condition that carry ledger row `c` is of the activation `active`, the
/// `registry_state` row, names.
pub(crate) const ACTIVE_LEDGER_ROW_SQL: &str =
    "c.candidate_package_digest=active.active_package_digest
                AND c.activation_id=active.active_activation_id";

/// A frozen submission that is not blocked and that the active activation
/// carried under the Action revision `current_revision` names: a ledger row
/// binding the exact frozen submission to that revision. The row-level
/// policies and the Rust gate share this one condition; a block is never
/// lifted by a row. `grant` is the condition on the row's current system
/// grant revision. Reads `p_state` and `p_frozen` from the enclosing query.
pub(crate) fn carried_submission_sql(current_revision: &str, grant: &str) -> String {
    format!(
        "(p_state.blocked_reason IS NULL AND EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_activation_compatibility c
              JOIN registry_internal.registry_state active ON active.singleton
              WHERE {ledger_row}
                AND c.current_action_revision={current_revision}
                AND c.frozen_system_grant_revision IS NOT DISTINCT FROM (p_frozen.snapshot ->> 'systemGrantRevision')
                AND ({grant})
                AND {ACTIVE_LEDGER_ROW_SQL}
          ))",
        ledger_row = ledger_row_sql("p_frozen", "p_state.action_revision"),
    )
}

fn carried_across_activation_expression(ctx: &str) -> String {
    carried_submission_sql(
        &format!("({ctx} ->> 'actionRevision')"),
        &format!(
            "{ctx} ->> 'actorKind'='caller' OR
                     c.current_system_grant_revision=({ctx} ->> 'systemGrantRevision')"
        ),
    )
}

fn frozen_read_target_expression(applied: bool) -> String {
    let states = if applied {
        "IN ('submitted', 'applied')"
    } else {
        "= 'submitted'"
    };
    let carried = carried_across_activation_expression("_ctx.ctx");
    format!("EXISTS (
        SELECT 1 FROM (SELECT {CONTEXT} AS ctx) AS _ctx
        JOIN registry_internal.registry_proposal_state AS p_state
          ON p_state.action_id=(_ctx.ctx ->> 'actionId')
        JOIN registry_internal.registry_proposal_submissions AS p_frozen
          ON p_frozen.action_id=p_state.action_id AND p_frozen.proposal_id=p_state.proposal_id
         AND p_frozen.submission_version=p_state.submission_version
        WHERE jsonb_typeof(_ctx.ctx)='object'
          AND p_state.proposal_id=(CASE WHEN (_ctx.ctx ->> 'proposalId') ~* {UUID_REGEX} THEN (_ctx.ctx ->> 'proposalId')::uuid END)
          AND p_state.submission_version=(CASE WHEN (_ctx.ctx ->> 'submissionVersion') ~ '^[0-9]{{1,10}}$' THEN (_ctx.ctx ->> 'submissionVersion')::bigint END)
          AND p_state.state {states} AND p_state.blocked_reason IS NULL AND p_state.detail_erased_at IS NULL
          AND p_state.action_revision=COALESCE(_ctx.ctx ->> 'frozenActionRevision', _ctx.ctx ->> 'actionRevision')
          AND p_frozen.contract_fingerprint=COALESCE(_ctx.ctx ->> 'frozenActionRevision', _ctx.ctx ->> 'actionRevision')
          AND p_frozen.effect_digest=(_ctx.ctx ->> 'effectDigest') AND p_frozen.erased_at IS NULL
          AND (p_state.action_revision=(_ctx.ctx ->> 'actionRevision') OR {carried})
          AND (_ctx.ctx ->> 'actorKind'='caller' OR (
              p_frozen.snapshot ->> 'systemGrantRevision'=COALESCE(_ctx.ctx ->> 'frozenSystemGrantRevision', _ctx.ctx ->> 'systemGrantRevision')
              AND p_frozen.effect_digest=(_ctx.ctx ->> 'frozenSubmissionDigest')
          ))
          AND (EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_targets AS p_target
              WHERE p_target.action_id=p_frozen.action_id AND p_target.proposal_id=p_frozen.proposal_id
                AND p_target.submission_version=p_frozen.submission_version
                AND p_target.target_entity_id=(_ctx.ctx ->> 'targetEntityId')
                AND p_target.target_record_id=(CASE WHEN (_ctx.ctx ->> 'targetRecordId') ~* {UUID_REGEX} THEN (_ctx.ctx ->> 'targetRecordId')::uuid END)
                AND p_target.erased_at IS NULL
          ) OR EXISTS (
              SELECT 1 FROM jsonb_array_elements(p_frozen.snapshot -> 'inputTargets') AS p_input(value)
              WHERE p_input.value ->> 'recordType'=(_ctx.ctx ->> 'targetEntityId')
                AND p_input.value ->> 'recordId'=(_ctx.ctx ->> 'targetRecordId')
          ))
    )")
}

fn frozen_target_expression(operation: Operation) -> String {
    let carried = carried_across_activation_expression("_ctx.ctx");
    format!("EXISTS (
        SELECT 1 FROM (SELECT {CONTEXT} AS ctx) AS _ctx
        JOIN registry_internal.registry_proposal_state AS p_state
          ON p_state.action_id=(_ctx.ctx ->> 'actionId')
        JOIN registry_internal.registry_proposal_submissions AS p_frozen
          ON p_frozen.action_id=p_state.action_id AND p_frozen.proposal_id=p_state.proposal_id
         AND p_frozen.submission_version=p_state.submission_version
        JOIN registry_internal.registry_proposal_targets AS p_target
          ON p_target.action_id=p_frozen.action_id AND p_target.proposal_id=p_frozen.proposal_id
         AND p_target.submission_version=p_frozen.submission_version
        WHERE jsonb_typeof(_ctx.ctx)='object'
          AND p_state.proposal_id=(CASE WHEN (_ctx.ctx ->> 'proposalId') ~* {UUID_REGEX} THEN (_ctx.ctx ->> 'proposalId')::uuid END)
          AND p_state.submission_version=(CASE WHEN (_ctx.ctx ->> 'submissionVersion') ~ '^[0-9]{{1,10}}$' THEN (_ctx.ctx ->> 'submissionVersion')::bigint END)
          AND p_state.state='submitted' AND p_state.blocked_reason IS NULL AND p_state.detail_erased_at IS NULL
          AND p_state.action_revision=COALESCE(_ctx.ctx ->> 'frozenActionRevision', _ctx.ctx ->> 'actionRevision')
          AND p_frozen.contract_fingerprint=COALESCE(_ctx.ctx ->> 'frozenActionRevision', _ctx.ctx ->> 'actionRevision')
          AND p_frozen.effect_digest=(_ctx.ctx ->> 'effectDigest') AND p_frozen.erased_at IS NULL
          AND (p_state.action_revision=(_ctx.ctx ->> 'actionRevision') OR {carried})
          AND (_ctx.ctx ->> 'actorKind'='caller' OR (
              p_frozen.snapshot ->> 'systemGrantRevision'=COALESCE(_ctx.ctx ->> 'frozenSystemGrantRevision', _ctx.ctx ->> 'systemGrantRevision')
              AND p_frozen.effect_digest=(_ctx.ctx ->> 'frozenSubmissionDigest')
          ))
          AND p_target.target_entity_id=(_ctx.ctx ->> 'targetEntityId')
          AND p_target.target_record_id=(CASE WHEN (_ctx.ctx ->> 'targetRecordId') ~* {UUID_REGEX} THEN (_ctx.ctx ->> 'targetRecordId')::uuid END)
          AND p_target.operation={} AND p_target.erased_at IS NULL
          AND p_target.expected_revision IS NOT DISTINCT FROM (CASE WHEN {} THEN (_ctx.ctx ->> 'expectedRevision')::bigint END)
    )", quote_literal(operation_name(operation)), bigint_range_guard("_ctx.ctx ->> 'expectedRevision'"))
}

fn add_system_policies(
    result: &mut Vec<DdlPolicy>,
    entity: &CompiledEntity,
    action: &CompiledAction,
    grant: &crate::model::CompiledSystemApplyGrant,
    locks: MembershipLocks,
    grouped: bool,
) {
    const PROFILE: &str = "system-proposal-apply";
    let targets = grant
        .targets
        .iter()
        .filter(|target| target.entity_id == entity.id)
        .collect::<Vec<_>>();
    if targets.is_empty() {
        return;
    }
    let ctx = "_ctx.ctx";
    let system_base_checks = |extra: &[String]| {
        let mut checks = vec![
            format!("jsonb_typeof({ctx}) = 'object'"),
            format!("{ctx} ->> 'version' = '1'"),
            format!("{ctx} ->> 'actorKind' = 'system'"),
            format!("{ctx} ->> 'actionId' = {}", quote_literal(&action.id)),
            format!("{ctx} ->> 'actionRevision' = {}", quote_literal(&action.definition_revision)),
            format!("{ctx} ->> 'systemGrantRevision' = {}", quote_literal(&grant.revision)),
            format!("{ctx} ->> 'selectedAccessProfile' = '{PROFILE}'"),
            format!("NULLIF(current_setting('registry.access_profile', true), '') = '{PROFILE}'"),
            format!("{ctx} ->> 'principal' = 'urn:registrystack:breg:system:proposal-apply'"),
            "NULLIF(current_setting('registry.principal', true), '') = 'urn:registrystack:breg:system:proposal-apply'".to_owned(),
            "NULLIF(current_setting('registry.purpose', true), '') IS NULL".to_owned(),
            format!("{ctx} ->> 'purpose' IS NULL"),
            format!("{ctx} -> 'rowBoundaries' = '[]'::jsonb"),
            format!("{ctx} ->> 'authorityOperation' = 'apply'"),
            format!("{ctx} ->> 'targetEntityId' = {}", quote_literal(&entity.id)),
        ];
        checks.extend(extra.iter().cloned());
        format!(
            "{LEADING_CTX_GUARD} AND (SELECT COALESCE(({}), false) FROM ({CTX_FROM}) AS _ctx) AND {} AND record_lifecycle = 'active'",
            checks.join(" AND "),
            uuid_equality_scalar(
                RECORD_ID_COLUMN,
                CTX_FROM,
                "_ctx.ctx ->> 'targetRecordId'",
                Some("jsonb_typeof(_ctx.ctx) = 'object'"),
            ),
        )
    };
    let applies_to = system_policy_role(entity, PROFILE, locks);
    let read_fields = targets
        .iter()
        .flat_map(|target| &target.read_fields)
        .cloned()
        .collect::<BTreeSet<_>>();
    let read_fields = serde_json::to_string(&read_fields).expect("compiled fields serialize");
    let read_base = system_base_checks(&[
        format!("{ctx} ->> 'phase' IN ('inspection', 'application')"),
        format!("{ctx} ->> 'operation' = 'get'"),
        format!("jsonb_typeof({ctx} -> 'fields') = 'array'"),
        format!(
            "({ctx} -> 'fields') <@ {}::jsonb",
            quote_literal(&read_fields)
        ),
    ]);
    let read = format!(
        "({read_base}) AND ({})",
        frozen_read_target_expression(true)
    );
    if grouped {
        let read_pairs = BTreeSet::from([("inspection", "get"), ("application", "get")]);
        for command in [PolicyCommand::Select, PolicyCommand::Update] {
            result.push(DdlPolicy {
                permissive: true,
                name: grouped_policy_name(action, entity, PROFILE, None, &read_pairs, command),
                command,
                access_profile: PROFILE.to_owned(),
                applies_to: applies_to.clone(),
                using_expression: Some(read.clone()),
                check_expression: (command == PolicyCommand::Update).then(|| "false".to_owned()),
            });
        }
    } else {
        for phase in ["inspection", "application"] {
            for command in [PolicyCommand::Select, PolicyCommand::Update] {
                result.push(DdlPolicy {
                    permissive: true,
                    name: policy_name(action, entity, PROFILE, None, phase, "get", command),
                    command,
                    access_profile: PROFILE.to_owned(),
                    applies_to: applies_to.clone(),
                    using_expression: Some(read.clone()),
                    check_expression: (command == PolicyCommand::Update)
                        .then(|| "false".to_owned()),
                });
            }
        }
    }
    for operation in [Operation::Create, Operation::Patch] {
        let fields = targets
            .iter()
            .filter(|target| target.operation == operation)
            .flat_map(|target| &target.fields)
            .cloned()
            .collect::<BTreeSet<_>>();
        if fields.is_empty() {
            continue;
        }
        let fields = serde_json::to_string(&fields).expect("compiled fields serialize");
        let base = system_base_checks(&[
            format!("{ctx} ->> 'phase' = 'application'"),
            format!(
                "{ctx} ->> 'operation' = {}",
                quote_literal(operation_name(operation))
            ),
            format!("jsonb_typeof({ctx} -> 'fields') = 'array'"),
            format!("({ctx} -> 'fields') <@ {}::jsonb", quote_literal(&fields)),
        ]);
        let bounded = format!("({base}) AND ({})", frozen_target_expression(operation));
        result.push(DdlPolicy {
            permissive: true,
            name: policy_name(
                action,
                entity,
                PROFILE,
                None,
                "application",
                operation_name(operation),
                PolicyCommand::Select,
            ),
            command: PolicyCommand::Select,
            access_profile: PROFILE.to_owned(),
            applies_to: applies_to.clone(),
            using_expression: Some(bounded.clone()),
            check_expression: None,
        });
        let command = if operation == Operation::Create {
            PolicyCommand::Insert
        } else {
            PolicyCommand::Update
        };
        let expected_revision = bigint_value_scalar(
            CTX_FROM,
            "_ctx.ctx ->> 'expectedRevision'",
            Some("jsonb_typeof(_ctx.ctx) = 'object'"),
        );
        result.push(DdlPolicy {
            permissive: true,
            name: policy_name(
                action,
                entity,
                PROFILE,
                None,
                "application",
                operation_name(operation),
                command,
            ),
            command,
            access_profile: PROFILE.to_owned(),
            applies_to: applies_to.clone(),
            using_expression: (operation == Operation::Patch)
                .then(|| format!("({bounded}) AND record_revision = {expected_revision}")),
            check_expression: Some(bounded),
        });
    }
}

fn grouped_policy_name(
    action: &CompiledAction,
    entity: &CompiledEntity,
    profile: &str,
    party: Option<&str>,
    pairs: &BTreeSet<(&'static str, &'static str)>,
    command: PolicyCommand,
) -> String {
    if pairs.len() == 1 {
        let (phase, operation) = pairs.iter().next().expect("single pair");
        return policy_name(action, entity, profile, party, phase, operation, command);
    }
    let mut hash = Sha256::new();
    hash.update(b"breg/proposal-target-rls/grouped/v1");
    for value in [
        action.id.as_str(),
        entity.id.as_str(),
        profile,
        command.as_sql(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    if let Some(party) = party {
        hash.update((party.len() as u64).to_be_bytes());
        hash.update(party.as_bytes());
    }
    for (phase, operation) in pairs {
        for value in [*phase, *operation] {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
    }
    format!("registry_proposal_{}", hex_prefix(&hash.finalize(), 20))
}

fn policy_name(
    action: &CompiledAction,
    entity: &CompiledEntity,
    profile: &str,
    party: Option<&str>,
    phase: &str,
    operation: &str,
    command: PolicyCommand,
) -> String {
    let mut hash = Sha256::new();
    hash.update(b"breg/proposal-target-rls/v1");
    for value in [
        &action.id,
        &entity.id,
        profile,
        phase,
        operation,
        command.as_sql(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    // A party-qualified policy adds its party; every other name is unchanged.
    if let Some(party) = party {
        hash.update((party.len() as u64).to_be_bytes());
        hash.update(party.as_bytes());
    }
    // PostgreSQL truncates identifiers after 63 bytes. Keep the complete
    // generated name below that boundary so installation and verification
    // compare exactly the same policy identity.
    format!("registry_proposal_{}", hex_prefix(&hash.finalize(), 20))
}
