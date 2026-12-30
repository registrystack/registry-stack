// SPDX-License-Identifier: Apache-2.0
//! Immediate-action authoring compilation.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_canonical_json::canonicalize_json;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::contract::{
    AccessProfileSource, ActionEffectSource, ActionInputSource, ActionSource, ActionValueSource,
    FieldTypeSource, Operation, ProjectAccessProfileSource, ProposalPolicySource,
    ProposalReviewSource, RowBoundarySource, DECIMAL_BOUNDS_REQUIREMENTS, MAXIMUM_ADDITIONAL_FORMS,
    MAXIMUM_ADDITIONAL_FORM_INPUTS,
};
use crate::diagnostics::Diagnostic;
use crate::logical_names::{default_api_name, reserved_logical_name, valid_api_name};
mod approval;
#[cfg(feature = "runtime")]
pub(crate) use approval::trusted_filing_digests;
mod commit_evidence;
use crate::model::{
    ActionRouteKind, CompiledAction, CompiledActionAccessEntry, CompiledActionAttachment,
    CompiledActionInput, CompiledActionInventory, CompiledActionPermission, CompiledActionRoute,
    CompiledActionTargetPermission, CompiledActionTargetUse, CompiledActionTargetUseSource,
    CompiledCommitGuard, CompiledEntity, CompiledPlanEffect, CompiledPlanMutation,
    CompiledPlanTarget, CompiledPlanTargetBinding, CompiledPlanValue, CompiledProposalPermission,
    HttpMethod, ProposalOperation,
};
use crate::plan::{MAX_PLAN_FIELD_MUTATIONS, MAX_PLAN_SNAPSHOT_BYTES, MAX_PLAN_TARGETS};

/// The longest authored guard label, matching the longest Function refusal label.
const MAXIMUM_GUARD_LABEL_BYTES: usize = 256;

type CompiledEffectSet = (
    Vec<CompiledPlanEffect>,
    Vec<CompiledActionTargetUse>,
    BTreeSet<String>,
);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CollectedActionSource {
    pub source: ActionSource,
    pub source_module: Option<String>,
}

pub(crate) struct CollectedFunctionSource {
    pub source: crate::contract::FunctionSource,
    pub source_module: Option<String>,
}

// The compiler inputs stay explicit because each collection has a distinct
// validation boundary and lifetime.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_immediate_actions(
    actions: &BTreeMap<String, CollectedActionSource>,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
    assets: &[crate::contract::ModuleAssetSource],
    functions: &BTreeMap<String, CollectedFunctionSource>,
    review_authorities: &[crate::contract::ReviewAuthoritySource],
    project: &crate::contract::RegistryProject,
    timer_actions: &BTreeSet<String>,
    hook_profiles: &BTreeSet<&str>,
    refuse_undeclared_fields: bool,
) -> Result<CompiledActionInventory, Vec<Diagnostic>> {
    let mut errors = Vec::new();
    validate_action_permission_sources(actions, profiles, &mut errors);
    let mut compiled_actions = Vec::new();
    let mut routes = Vec::new();
    let mut access = Vec::new();
    for collected in actions.values() {
        let diagnostics_start = errors.len();
        if let Some(compiled) = compile_action(
            collected,
            entities,
            profiles,
            assets,
            functions,
            review_authorities,
            project,
            timer_actions,
            hook_profiles,
            &mut errors,
        ) {
            let action_routes = compile_action_routes(&compiled, profiles, &mut errors);
            let action_access = action_routes
                .iter()
                .map(|route| CompiledActionAccessEntry {
                    route_id: route.id.clone(),
                    action_id: route.action_id.clone(),
                    operation: route.operation,
                    profile_ids: route.access_profiles.iter().cloned().collect(),
                    default_profile_id: route.default_access_profile.clone(),
                })
                .collect::<Vec<_>>();
            routes.extend(action_routes);
            access.extend(action_access);
            compiled_actions.push(compiled);
        }
        for diagnostic in &mut errors[diagnostics_start..] {
            diagnostic.path = diagnostic.path.replacen(
                "actions[]",
                &format!("actions[{}]", collected.source.id),
                1,
            );
        }
    }
    if refuse_undeclared_fields {
        validate_script_fields(actions, functions, assets, &mut errors);
    }
    approval::validate_writers(&compiled_actions, entities, &mut errors);
    routes.sort_by(|left, right| {
        (&left.path, left.method, &left.id).cmp(&(&right.path, right.method, &right.id))
    });
    access.sort_by(|left, right| {
        (&left.action_id, &left.route_id).cmp(&(&right.action_id, &right.route_id))
    });
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(CompiledActionInventory {
        actions: compiled_actions,
        routes,
        access,
    })
}

/// Refuse a script that directly returns a field no Action that runs it declares
/// for that write. Actions may share a script and each take their own branch of
/// it, so no Action is judged alone.
fn validate_script_fields(
    actions: &BTreeMap<String, CollectedActionSource>,
    functions: &BTreeMap<String, CollectedFunctionSource>,
    assets: &[crate::contract::ModuleAssetSource],
    errors: &mut Vec<Diagnostic>,
) {
    let mut scripts = BTreeMap::new();
    for action in actions.values() {
        let crate::contract::ActionPlanSource::Function {
            function, writes, ..
        } = &action.source.plan
        else {
            continue;
        };
        let Some(function) = functions.get(function) else {
            continue;
        };
        let (_, slots) = scripts
            .entry((
                function.source_module.as_deref(),
                function.source.source.as_str(),
                function.source.entrypoint.as_str(),
            ))
            .or_insert_with(|| (&function.source.id, BTreeMap::<_, BTreeSet<_>>::new()));
        for write in writes {
            slots
                .entry(write.id.as_str())
                .or_default()
                .extend(write.fields.iter().map(String::as_str));
        }
    }
    for ((module, path, entrypoint), (function, slots)) in scripts {
        let script = assets
            .iter()
            .find(|asset| asset.module.as_deref() == module && asset.path == path)
            .and_then(|asset| std::str::from_utf8(&asset.bytes).ok())
            .filter(|script| {
                crate::rhai_planner::compile_entrypoint_detailed(script, entrypoint).is_ok()
            });
        let Some(script) = script else { continue };
        for position in crate::rhai_literal_lint::undeclared_fields(script, entrypoint, &slots) {
            errors.push(Diagnostic::error(
                "breg.action.plan-literal-field-undeclared",
                format!("actionPlans[id={function}].source"),
                &format!(
                    "Direct returned effects[] sets or clears a field its slot does not declare; correct the name or add the field to the slot's fields in plan.writes{}",
                    script_location(position)
                ),
            ));
        }
    }
}

/// A place in a script, to end a message with.
fn script_location(position: rhai::Position) -> String {
    match (position.line(), position.position()) {
        (Some(line), Some(column)) => format!(" at line {line}, column {column}"),
        (Some(line), None) => format!(" at line {line}"),
        _ => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_action(
    collected: &CollectedActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
    assets: &[crate::contract::ModuleAssetSource],
    functions: &BTreeMap<String, CollectedFunctionSource>,
    review_authorities: &[crate::contract::ReviewAuthoritySource],
    project: &crate::contract::RegistryProject,
    timer_actions: &BTreeSet<String>,
    hook_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) -> Option<CompiledAction> {
    let action = &collected.source;
    validate_id(&action.id, "actions[].id", errors);
    if action
        .evidence
        .len()
        .saturating_add(action.commit_guards.evidence.len())
        > crate::action_evidence_contracts::MAX_EVIDENCE_CAPABILITIES
    {
        errors.push(Diagnostic::error(
            "breg.action.evidence-capabilities-bounds",
            "actions[].commitGuards.evidence",
            "plan and commit Evidence together support at most two capabilities",
        ));
    }
    if action.is_proposal() && action.consent_issuer.is_some() {
        errors.push(Diagnostic::error(
            "breg.action.proposal-consent-unsupported",
            "actions[].consentIssuer",
            "consentIssuer requires immediate Action authority semantics",
        ));
    }
    crate::consent::validate_action(action, entities, profiles, errors);
    if action.inputs.is_empty() {
        errors.push(Diagnostic::error(
            "breg.action.inputs-empty",
            "actions[].inputs",
            "an Action must declare at least one typed input",
        ));
    }
    let mut inputs = compile_inputs(&action.inputs, "actions[].inputs[]", entities, errors);
    let input_map = inputs
        .iter()
        .map(|input| (input.id.as_str(), input))
        .collect::<BTreeMap<_, _>>();
    let (handler, (effects, mut target_uses, result_effects)) =
        if let crate::contract::ActionPlanSource::Function {
            function,
            inputs: bound_inputs,
            writes,
            refusals,
        } = &action.plan
        {
            let Some(function_source) = functions.get(function) else {
                errors.push(Diagnostic::error(
                    "breg.action.plan-unknown",
                    "actions[].plan.actionPlan",
                    "the plan must reference a declared Action Plan",
                ));
                return None;
            };
            let function = &function_source.source;
            let bound_capabilities = if action.evidence.is_empty() {
                BTreeSet::new()
            } else {
                ["evidence".to_owned()].into_iter().collect()
            };
            let function_capabilities = function
                .capabilities
                .iter()
                .map(|capability| capability.as_str().to_owned())
                .collect::<BTreeSet<_>>();
            if !bound_capabilities.is_subset(&function_capabilities)
                || function.abi != crate::contract::ACTION_PLAN_ABI_V1
            {
                errors.push(Diagnostic::error("breg.action.plan-contract-invalid", "actions[].plan.actionPlan", "the Action Plan requires the action-plan ABI and a capability ceiling containing every bound capability"));
            }
            if action.is_proposal() && !action.evidence.is_empty() {
                errors.push(Diagnostic::error("breg.action.proposal-capability-unsupported", "actions[].plan", "proposal planning is input-only Rhai; remove the unsupported Evidence declaration"));
            }
            if bound_inputs.iter().collect::<BTreeSet<_>>().len() != bound_inputs.len()
                || bound_inputs
                    .iter()
                    .any(|input| !input_map.contains_key(input.as_str()))
            {
                errors.push(Diagnostic::error(
                    "breg.action.plan-input-unknown",
                    "actions[].plan.inputs",
                    "Action Plan inputs must uniquely name declared Action inputs",
                ));
            }
            let function_inputs = bound_inputs
                .iter()
                .filter_map(|id| {
                    input_map
                        .get(id.as_str())
                        .map(|input| (id.as_str(), *input))
                })
                .collect::<BTreeMap<_, _>>();
            let (handler, effects) = compile_handler(
                collected,
                writes,
                refusals,
                function,
                function_source.source_module.as_deref(),
                bound_inputs,
                &bound_capabilities,
                &function_inputs,
                entities,
                assets,
                errors,
            )?;
            (Some(handler), effects)
        } else {
            (None, compile_effects(action, &input_map, entities, errors)?)
        };
    for input in &inputs {
        let FieldTypeSource::Reference { target, .. } = &input.field_type else {
            continue;
        };
        if !target_uses.iter().any(|use_| matches!(&use_.source, CompiledActionTargetUseSource::Input { input: binding } if binding == &input.id)) {
            target_uses.push(CompiledActionTargetUse { entity_id: target.clone(), operation: Operation::Get, fields: BTreeSet::new(), source: CompiledActionTargetUseSource::Input { input: input.id.clone() }, condition_required: false });
        }
    }
    for guard in &action.commit_guards.targets {
        let Some(input) = input_map.get(guard.input.as_str()) else {
            continue;
        };
        let FieldTypeSource::Reference { target, .. } = &input.field_type else {
            continue;
        };
        let guard_fields = guard
            .when
            .as_ref()
            .map(registry_platform_predicate::PredicateExpr::subjects)
            .unwrap_or_default();
        if let Some(use_) = target_uses.iter_mut().find(|use_| {
            use_.operation == Operation::Get
                && matches!(&use_.source,
            CompiledActionTargetUseSource::Input {input} if input == &guard.input)
        }) {
            use_.fields.extend(guard_fields);
            use_.condition_required |= !action.is_proposal() && guard.revision.is_some();
        } else {
            target_uses.push(CompiledActionTargetUse {
                entity_id: target.clone(),
                operation: Operation::Get,
                fields: guard_fields,
                source: CompiledActionTargetUseSource::Input {
                    input: guard.input.clone(),
                },
                condition_required: !action.is_proposal() && guard.revision.is_some(),
            });
        }
    }
    if let Some(approval) = &action.commit_guards.approval {
        approval::validate(
            action,
            approval,
            &input_map,
            entities,
            review_authorities,
            &mut target_uses,
            errors,
        );
    }
    let commit_evidence = commit_evidence::compile(
        project,
        action,
        &input_map,
        entities,
        assets,
        &mut target_uses,
        errors,
    );
    if let crate::contract::ActionExecutionSource::Proposal { proposal } = &action.execution {
        // Submit reads the subject field of the referenced Record, like a
        // commit guard reads its field.
        if let Some(crate::contract::ProposalSubjectSource {
            input,
            field: Some(field),
        }) = &proposal.subject
        {
            if let Some(binding) = input_map.get(input.as_str()) {
                if let FieldTypeSource::Reference { .. } = &binding.field_type {
                    if let Some(existing) = target_uses.iter_mut().find(|use_| use_.operation == Operation::Get && matches!(&use_.source, CompiledActionTargetUseSource::Input { input: selected } if selected == input)) {
                        existing.fields.insert(field.clone());
                    }
                }
            }
        }
        if let Some(context) = &proposal.review_context {
            for projection in context.fields.values() {
                if let crate::contract::ProposalContextValueSource::Record { input, field } =
                    projection
                {
                    if let Some(binding) = input_map.get(input.as_str()) {
                        if let FieldTypeSource::Reference { target, .. } = &binding.field_type {
                            if let Some(existing) = target_uses.iter_mut().find(|use_| use_.operation == Operation::Get && matches!(&use_.source, CompiledActionTargetUseSource::Input { input: selected } if selected == input)) {
                                existing.fields.insert(field.clone());
                            } else {
                                target_uses.push(CompiledActionTargetUse { entity_id: target.clone(), operation: Operation::Get, fields: BTreeSet::from([field.clone()]), source: CompiledActionTargetUseSource::Input { input: input.clone() }, condition_required: false });
                            }
                        }
                    }
                }
            }
        }
    }
    let requires = compile_requirements(action, &input_map, entities, &target_uses, errors);
    let concurrency = action.concurrency();
    if concurrency == crate::contract::ActionConcurrency::CurrentRevision {
        validate_current_revision(action, &requires, &effects, handler.is_some(), errors);
        // The caller proves no revision: the guards run against the locked
        // current row instead, so no target use asks for a condition.
        for use_ in &mut target_uses {
            use_.condition_required = false;
        }
    }
    let attachments = compile_action_attachments(action, &inputs, entities, timer_actions, errors);
    let writes_path = if handler.is_some() {
        "actions[].plan.writes"
    } else {
        "actions[].plan.effects"
    };
    validate_plan_bounds(
        writes_path,
        &inputs,
        entities,
        &effects,
        &target_uses,
        errors,
    );
    let permissions = compile_permissions(
        action,
        entities,
        profiles,
        &target_uses,
        &result_effects,
        hook_profiles,
        errors,
    );
    // A Proposal Action nobody can start is closed to new work while its open
    // Proposals go on. The compiler reports it as a finding.
    if permissions.is_empty() && !timer_actions.contains(&action.id) && !action.is_proposal() {
        errors.push(Diagnostic::error(
            "breg.action.permission-missing",
            format!("actions[id={}]", action.id),
            &format!("no access profile may call Action `{}`; name it in `permissions.actions` of an access profile, with `operations: [invoke]` and its `targets`", action.id),
        ));
    }
    let condition_route = (!action.is_proposal()
        && target_uses.iter().any(|use_| use_.condition_required))
    .then(|| format!("/v1/actions/{}/target-conditions", action.id));
    let mut execution = compile_execution(
        action,
        entities,
        profiles,
        review_authorities,
        &target_uses,
        hook_profiles,
        errors,
    );
    if let crate::model::CompiledActionExecution::Proposal { proposal } = &mut execution {
        proposal.promotions = compile_attachment_promotions(
            action,
            &effects,
            &proposal.attachments,
            entities,
            errors,
        );
    }
    if handler.is_none() {
        let derived = derive_input_rules(&effects, entities);
        for input in &mut inputs {
            if let Some((derived_req, derived_allow)) = derived.get(&input.id) {
                input.derived_required_when = derived_req.clone();
                input.derived_allowed_when = derived_allow.clone();
            }
        }
    }
    let compiled = CompiledAction {
        api_name: action
            .api_name
            .clone()
            .unwrap_or_else(|| default_api_name(&action.id)),
        display: action.display(),
        grouping: action.presentation.compiled(),
        execution,
        concurrency,
        definition_revision: String::new(),
        evidence: Vec::new(),
        commit_evidence,
        approval: action.commit_guards.approval.clone(),
        id: action.id.clone(),
        source_module: collected.source_module.clone(),
        route: format!(
            "/v1/actions/{}{}",
            action.id,
            if action.is_proposal() {
                "/proposals"
            } else {
                ""
            }
        ),
        condition_route,
        handler,
        inputs,
        effects,
        attachments,
        requires,
        target_uses,
        permissions,
        result_effects,
        maximum_targets: MAX_PLAN_TARGETS,
        maximum_field_mutations: MAX_PLAN_FIELD_MUTATIONS,
        maximum_snapshot_bytes: MAX_PLAN_SNAPSHOT_BYTES,
        consent_issuer: action.consent_issuer,
    };
    approval::validate_sources(&compiled, errors);
    validate_identifier_allocation(&compiled, entities, errors);
    Some(compiled)
}

/// A scripted Plan may use any of its declared create slots. Check the same
/// ceiling as for a fixed Plan, without predicting which slots the script uses.
fn validate_identifier_allocation(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) {
    use crate::contract::ProposalContextValueSource;
    let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return;
    };
    if proposal.allocate_identifiers.is_submit() {
        return;
    }
    let creates = action
        .target_uses
        .iter()
        .filter(|target| target.operation == Operation::Create)
        .map(|target| &target.entity_id)
        .collect::<BTreeSet<_>>();
    for id in creates {
        let Some(entity) = entities.get(id) else {
            continue;
        };
        let generated = entity
            .generated_fields()
            .map(|field| &field.id)
            .collect::<BTreeSet<_>>();
        if generated.is_empty() {
            continue;
        }
        let mut projections = BTreeMap::new();
        if let Some(context) = &proposal.review_context {
            for (name, source) in &context.fields {
                let ProposalContextValueSource::Changes {
                    record_type,
                    fields,
                } = source
                else {
                    continue;
                };
                if record_type != id {
                    continue;
                }
                projections.insert(name, fields);
                for field in fields.iter().filter(|field| generated.contains(*field)) {
                    errors.push(Diagnostic::error(
                        "breg.proposal.context-deferred-identifier",
                        format!("actions[id={}].execution.proposal.reviewContext.fields.{name}.fields", action.id),
                        &format!("Record type `{id}` gets `{field}` at Apply, after review. Remove `{field}` from this selection or use `allocateIdentifiers: submit`."),
                    ));
                }
            }
        }

        let refuse = |path: String, field: &str| {
            Diagnostic::error(
                "breg.proposal.access-deferred-identifier",
                path,
                &format!("Action `{}` creates Record type `{id}` with `{field}` allocated at Apply. Base access and disclosure on a field available before Apply or use `allocateIdentifiers: submit`.", action.id),
            )
        };
        let check_boundaries =
            |path: String, boundaries: &[RowBoundarySource], errors: &mut Vec<Diagnostic>| {
                for boundary in boundaries {
                    if generated.contains(&boundary.field) {
                        errors.push(refuse(
                            format!("{path}.rowBoundaries[field={}]", boundary.field),
                            &boundary.field,
                        ));
                    }
                }
            };
        // Start only reads existing inputs. Proposal grants also check the
        // prospective creates of a submitted version.
        for grant in &proposal.permissions {
            let Some(target) = grant.targets.iter().find(|target| &target.entity_id == id) else {
                continue;
            };
            check_boundaries(
                format!("accessProfiles[id={}].permissions.proposals[action={}].targets[recordType={id}]", grant.profile_id, action.id),
                &target.row_boundaries,
                errors,
            );
            // Write disclosure runs on the completed row. Only a changes
            // projection or a plain download of another uploader's file can
            // need ordinary Record Get authority on a prospective create.
            let Some(record) = entity
                .access_profiles
                .get(&grant.profile_id)
                .filter(|record| record.operations.contains(&Operation::Get))
            else {
                continue;
            };
            let context = grant
                .operations
                .contains(&ProposalOperation::GetReviewContext)
                || grant
                    .operations
                    .contains(&ProposalOperation::GetTaskGrantContext);
            let selected = grant
                .readable_context_fields
                .iter()
                .filter(|_| context)
                .filter_map(|name| projections.get(name))
                .flat_map(|fields| fields.iter())
                .collect::<BTreeSet<_>>();
            if selected.is_empty() && grant.readable_attachments.is_empty() {
                continue;
            }
            check_boundaries(
                format!(
                    "accessProfiles[id={}].permissions.records[recordType={id}]",
                    grant.profile_id
                ),
                &record.row_boundaries,
                errors,
            );
            for condition in crate::disclosure::plan(entity, &grant.profile_id).conditions() {
                use crate::model::DisclosureWithhold;
                let affects_read = match &condition.withhold {
                    DisclosureWithhold::Record => true,
                    DisclosureWithhold::History => !selected.is_empty(),
                    DisclosureWithhold::Fields(fields) => {
                        fields.iter().any(|field| selected.contains(field))
                    }
                };
                if !affects_read {
                    continue;
                }
                for field in condition.when.subjects() {
                    if generated.contains(&field) {
                        let path = format!(
                            "recordTypes[id={id}].disclosureConditions[id={}].when",
                            condition.id
                        );
                        errors.push(refuse(path, &field));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_handler(
    collected: &CollectedActionSource,
    declared_writes: &[crate::contract::ActionHandlerWriteSource],
    declared_refusals: &[crate::contract::ActionHandlerRefusalSource],
    function: &crate::contract::FunctionSource,
    function_module: Option<&str>,
    bound_inputs: &[String],
    capabilities: &BTreeSet<String>,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &BTreeMap<String, CompiledEntity>,
    assets: &[crate::contract::ModuleAssetSource],
    errors: &mut Vec<Diagnostic>,
) -> Option<(crate::model::CompiledPlanFunction, CompiledEffectSet)> {
    use crate::model::{
        CompiledPlanFunction, CompiledPlanFunctionKind, CompiledPlanFunctionLimits,
        CompiledPlanFunctionWrite, CompiledPlanReferenceSources, CompiledPlanWrite,
    };

    let path = format!("actions[id={}].plan", collected.source.id);
    let function_path = format!("actionPlans[id={}]", function.id);
    let abi = function.abi.as_str();
    if abi != crate::contract::ACTION_PLAN_ABI_V1 {
        errors.push(Diagnostic::error(
            "breg.action.handler-abi-invalid",
            format!("{function_path}.abi"),
            "the action handler ABI is not supported; declare registry.action-plan/v1",
        ));
    }
    let source_path = function.source.as_str();
    if !crate::plan::valid_function_path(source_path) {
        errors.push(Diagnostic::error(
            "breg.action.handler-source-invalid",
            format!("{function_path}.source"),
            "the handler script must be a bounded relative .rhai path",
        ));
        return None;
    }
    if declared_writes.is_empty() {
        errors.push(Diagnostic::error(
            "breg.action.handler-writes-empty",
            format!("{path}.writes"),
            "a handler requires at least one single-use write slot",
        ));
    }
    if inputs.len() > crate::rhai_planner::MAXIMUM_MAP_ENTRIES {
        errors.push(Diagnostic::error(
            "breg.action.handler-inputs-bound",
            format!("actions[{}].inputs", collected.source.id),
            "handler input count exceeds the engine map bound",
        ));
    }
    for input in inputs.values() {
        let input_path = format!("actions[{}].inputs[{}]", collected.source.id, input.id);
        match &input.field_type {
            FieldTypeSource::String { max_length, .. } | FieldTypeSource::Text { max_length }
                if u64::from(*max_length) * 4
                    > crate::rhai_planner::MAXIMUM_STRING_BYTES as u64 =>
            {
                errors.push(Diagnostic::error(
                    "breg.action.handler-input-string-bound",
                    format!("{input_path}.maximumLength"),
                    &format!(
                        "{} input strings support at most {} UTF-8 bytes; set maximumLength to {} or less so every Unicode value fits",
                        abi,
                        crate::rhai_planner::MAXIMUM_STRING_BYTES,
                        crate::rhai_planner::MAXIMUM_STRING_BYTES / 4,
                    ),
                ));
            }
            FieldTypeSource::Crs84Point { .. }
            | FieldTypeSource::Crs84Polygon { .. }
            | FieldTypeSource::Structured { .. } => {
                errors.push(Diagnostic::error(
                    "breg.action.handler-input-type-unsupported",
                    format!("{input_path}.type"),
                    &format!("{} accepts scalar inputs; use scalar fields or fixed effects for CRS84 geometry and structured values", abi),
                ));
            }
            _ => {}
        }
    }
    if declared_writes.len() > usize::from(MAX_PLAN_TARGETS) {
        errors.push(Diagnostic::error(
            "breg.action.handler-slots-bound",
            format!("{path}.writes"),
            "handler slot count exceeds the target ceiling",
        ));
    }
    let input_classification = inputs.values().map(|input| input.classification).max();
    let create_entities = declared_writes
        .iter()
        .filter(|write| write.operation == Operation::Create)
        .filter_map(|write| write.target.entity.clone())
        .collect::<BTreeSet<_>>();
    let mut ids = BTreeSet::new();
    let mut writes = Vec::new();
    let mut effects = Vec::new();
    let mut target_uses = BTreeMap::new();
    let mut written = BTreeMap::new();
    for slot in declared_writes {
        let slot_path = format!("{path}.writes[slot={}]", slot.id);
        validate_id(&slot.id, &format!("{slot_path}.id"), errors);
        if !ids.insert(slot.id.clone()) {
            errors.push(Diagnostic::error(
                "breg.action.handler-slot-duplicate",
                &slot_path,
                "handler slot identifiers must be unique",
            ));
        }
        let synthetic = ActionEffectSource {
            id: Some(slot.id.clone()),
            target: slot.target.clone(),
            operation: slot.operation,
            set: BTreeMap::new(),
            clear: Default::default(),
            attachments: BTreeMap::new(),
        };
        let diagnostics_start = errors.len();
        let target = compile_target(inputs, entities, &collected.source, &synthetic, errors);
        for diagnostic in &mut errors[diagnostics_start..] {
            diagnostic.path = diagnostic
                .path
                .replacen("actions[].plan.effects[]", &slot_path, 1);
        }
        let Some(target) = target else { continue };
        if let CompiledPlanTargetBinding::Existing { input } = &target.binding {
            if !inputs
                .get(input.as_str())
                .is_some_and(|input| input.required)
            {
                errors.push(Diagnostic::error(
                    "breg.action.handler-target-required",
                    &slot_path,
                    "a patch slot requires a required reference input",
                ));
            }
        }
        let target_entity = &entities[&target.entity_id];
        let mut fields = BTreeSet::new();
        let mut field_types = BTreeMap::new();
        let mut required_fields = BTreeSet::new();
        let mut reference_sources = BTreeMap::new();
        let mut mutations = Vec::new();
        let generates_create_field = slot.operation == Operation::Create
            && target_entity.generated_fields().next().is_some();
        if slot.fields.is_empty() && !generates_create_field {
            errors.push(Diagnostic::error(
                "breg.action.handler-fields-empty",
                &slot_path,
                "a write slot must declare at least one stored field",
            ));
        }
        for field_id in &slot.fields {
            let field_path = format!("{slot_path}.fields[field={field_id}]");
            if !fields.insert(field_id.clone()) {
                errors.push(Diagnostic::error(
                    "breg.action.handler-field-duplicate",
                    &field_path,
                    "slot fields must be unique",
                ));
            }
            let Some(field) = target_entity.fields.get(field_id) else {
                errors.push(Diagnostic::error(
                    "breg.action.handler-field-unknown",
                    &field_path,
                    "a slot field must name a stored target field",
                ));
                continue;
            };
            if field.generate.is_some() {
                errors.push(Diagnostic::error(
                    "breg.action.handler-field-generated",
                    &field_path,
                    "a handler cannot write a server-generated identifier",
                ));
                continue;
            }
            if slot.operation == Operation::Patch
                && target_entity.is_generated_identifier_immutable(field_id)
            {
                errors.push(Diagnostic::error(
                    "breg.action.handler-field-generated-scope",
                    &field_path,
                    "a handler cannot patch a field that scopes a generated identifier",
                ));
                continue;
            }
            if collected.source.is_proposal() && field.encryption.is_some() {
                refuse_proposal_encrypted_field(
                    &collected.source.id,
                    &target_entity.id,
                    field_id,
                    format!("{path}.writes[id={}].fields[field={field_id}]", slot.id),
                    errors,
                );
            }
            if input_classification
                .is_some_and(|classification| classification > field.classification)
            {
                errors.push(Diagnostic::error(
                    "breg.action.handler-classification-ceiling",
                    &field_path,
                    "handler inputs cannot flow to a less classified target field",
                ));
            }
            field_types.insert(field_id.clone(), field.field_type.clone());
            if field.required {
                required_fields.insert(field_id.clone());
            }
            if let FieldTypeSource::Reference {
                target: reference_target,
                ..
            } = &field.field_type
            {
                let reference_inputs = inputs.values().filter(|input| matches!(&input.field_type, FieldTypeSource::Reference { target, .. } if target == reference_target)).map(|input| input.id.clone()).collect::<BTreeSet<_>>();
                let allowed_creates = create_entities
                    .iter()
                    .filter(|entity| *entity == reference_target)
                    .cloned()
                    .collect::<BTreeSet<_>>();
                if reference_inputs.is_empty() && allowed_creates.is_empty() {
                    errors.push(Diagnostic::error(
                        "breg.action.handler-reference-source-missing",
                        &field_path,
                        "a reference write requires a compatible declared input or create slot",
                    ));
                }
                for input in &reference_inputs {
                    if !inputs[input.as_str()].required {
                        errors.push(Diagnostic::error(
                            "breg.action.handler-reference-required",
                            format!("actions[{}].inputs[{input}]", collected.source.id),
                            "reference sources admitted by a handler must be required inputs",
                        ));
                    }
                    remember_link_reference_use(input, inputs, &mut target_uses);
                }
                reference_sources.insert(
                    field_id.clone(),
                    CompiledPlanReferenceSources {
                        inputs: reference_inputs,
                        create_entities: allowed_creates,
                    },
                );
            }
            mutations.push(CompiledPlanMutation::Set {
                field: field_id.clone(),
                value: CompiledPlanValue::Literal {
                    value: serde_json::Value::Null,
                },
            });
            remember_write(
                &mut written,
                &target,
                field_id,
                &slot.id,
                &field_path,
                errors,
            );
        }
        if slot.operation == Operation::Create {
            required_fields = target_entity
                .fields
                .values()
                .filter(|field| field.required && field.generate.is_none())
                .map(|field| field.id.clone())
                .collect();
            if !required_fields.is_subset(&fields) {
                errors.push(Diagnostic::error(
                    "breg.action.handler-create-fields-incomplete",
                    &slot_path,
                    "a create slot must include every required stored field",
                ));
            }
        }
        if matches!(slot.operation, Operation::Create | Operation::Patch) {
            for target_field in target_entity.fields.values() {
                for (kind, expr) in target_field.field_rules() {
                    let controlling = expr.subjects();
                    if controlling.iter().any(|c| fields.contains(c))
                        && !fields.contains(&target_field.id)
                    {
                        let rule_id = crate::predicate::site::field_rule_id(&target_field.id, kind);
                        errors.push(Diagnostic::error(
                            "breg.field-rule.governed-field-unwritten",
                            format!("{slot_path}.fields"),
                            &format!(
                                "Action `{}` write slot `{}` includes a controlling field of rule `{rule_id}` on `{}` without governed field `{}`: add `{}` to `fields` so the script can `set` or `clear` it",
                                collected.source.id,
                                slot.id,
                                target_entity.id,
                                target_field.id,
                                target_field.id
                            ),
                        ));
                    }
                }
            }
        }
        remember_effect_use(
            &slot.id,
            slot.operation,
            &target,
            &mutations,
            &mut target_uses,
        );
        writes.push(CompiledPlanFunctionWrite {
            id: slot.id.clone(),
            ceiling: CompiledPlanWrite {
                target_entity_id: target.entity_id.clone(),
                target_from_input: slot.target.from_field.clone(),
                operation: slot.operation,
                fields,
                field_types,
                required_fields,
                reference_sources,
            },
        });
        effects.push(CompiledPlanEffect {
            id: slot.id.clone(),
            target,
            operation: slot.operation,
            mutations,
            depends_on: BTreeSet::new(),
        });
    }
    let mut refusals = BTreeMap::new();
    for refusal in declared_refusals {
        if !valid_code(&refusal.code)
            || refusal.label.trim().is_empty()
            || refusal.label.len() > 256
            || refusal.label.chars().any(char::is_control)
            || registry_platform_yaml::DisplayText::new(refusal.label.as_str()).is_err()
            || refusals
                .insert(refusal.code.clone(), refusal.label.clone())
                .is_some()
        {
            errors.push(Diagnostic::error("breg.action.handler-refusal-invalid", format!("{path}.refusals"), "refusals require unique bounded codes and non-empty display labels of at most 256 bytes without control or unsafe display characters"));
        }
    }
    if refusals.len() > crate::rhai_planner::MAXIMUM_MAP_ENTRIES {
        errors.push(Diagnostic::error(
            "breg.action.handler-refusal-bound",
            format!("{path}.refusals"),
            "the refusal catalogue exceeds its fixed bound",
        ));
    }
    let Some(asset) = assets
        .iter()
        .find(|asset| asset.module.as_deref() == function_module && asset.path == source_path)
    else {
        errors.push(Diagnostic::error(
            "breg.action.handler-source-missing",
            format!("{function_path}.source"),
            &format!("supply the action's owned handler asset at {source_path}"),
        ));
        return None;
    };
    if asset.bytes.is_empty() || asset.bytes.len() > crate::rhai_planner::MAXIMUM_SOURCE_BYTES {
        errors.push(Diagnostic::error(
            "breg.action.handler-source-bound",
            format!("{function_path}.source"),
            "the handler source must be non-empty and within its fixed byte bound",
        ));
        return None;
    }
    let Ok(script) = std::str::from_utf8(&asset.bytes) else {
        errors.push(Diagnostic::error(
            "breg.action.handler-source-encoding",
            format!("{function_path}.source"),
            "the handler source must be UTF-8",
        ));
        return None;
    };
    let uses_today = crate::action_handler::source_uses_today(script, &function.entrypoint);
    if let Err(error) =
        crate::rhai_planner::compile_entrypoint_detailed(script, &function.entrypoint)
    {
        use crate::rhai_planner::EntrypointCompileError;
        let (code, message) = match error {
                EntrypointCompileError::SourceBound => (
                    "breg.action.handler-source-bound",
                    "the handler source exceeds its fixed byte bound".to_owned(),
                ),
                EntrypointCompileError::Parse(position) => {
                    (
                        "breg.action.handler-parse",
                        format!(
                            "correct the Rhai syntax or unsupported construct{}",
                            script_location(position)
                        ),
                    )
                }
                EntrypointCompileError::Entrypoint => (
                    "breg.action.handler-entrypoint",
                    "declare exactly one public configured function entry point and do not overload functions".to_owned(),
                ),
            };
        let member = if code == "breg.action.handler-entrypoint" {
            "entrypoint"
        } else {
            "source"
        };
        errors.push(Diagnostic::error(
            code,
            format!("{function_path}.{member}"),
            &message,
        ));
        return None;
    }
    // The action's own Evidence declaration is what exposes the helper.
    // Its capabilities are checked against the reviewed contracts after
    // every handler has compiled, and an invalid declaration fails the
    // compile there.
    if crate::action_handler::compile_source_for_function(
        script,
        &function.entrypoint,
        !collected.source.evidence.is_empty(),
    )
    .is_err()
    {
        errors.push(Diagnostic::error(
                "breg.action.handler-helper-contract",
                format!("{function_path}.source"),
                "Evidence helpers require an evidence declaration on the action and evidence::resolve with exactly two arguments",
            ));
        return None;
    }
    let declared_refusals = refusals.keys().map(String::as_str).collect();
    let declared_effects = writes.iter().map(|slot| slot.id.as_str()).collect();
    let literal_faults = crate::rhai_literal_lint::inspect(
        script,
        &function.entrypoint,
        &declared_refusals,
        &declared_effects,
    )
    .into_iter()
    .map(|fault| (fault.code, fault.message.to_owned(), fault.position));
    let unavailable_calls = crate::rhai_literal_lint::unavailable_calls(script)
            .into_iter()
            .map(|call| {
                (
                    "breg.action.plan-unavailable",
                    format!(
                        "`{}` is not available to Action plans, which run without the clock, sleep, or Rhai's language-core functions; remove the call",
                        call.function
                    ),
                    call.position,
                )
            });
    for (code, message, position) in literal_faults.chain(unavailable_calls) {
        errors.push(Diagnostic::error(
            code,
            format!("{function_path}.source"),
            &format!("{message}{}", script_location(position)),
        ));
    }
    let conditioned = target_uses
        .values()
        .filter(|use_| use_.condition_required)
        .filter_map(|use_| match &use_.source {
            CompiledActionTargetUseSource::Input { input } => {
                Some((use_.entity_id.clone(), input.clone()))
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let target_uses = target_uses
        .into_values()
        .filter(|use_| {
            use_.condition_required
                || match &use_.source {
                    CompiledActionTargetUseSource::Input { input } => {
                        !conditioned.contains(&(use_.entity_id.clone(), input.clone()))
                    }
                    _ => true,
                }
        })
        .collect();
    Some((
        CompiledPlanFunction {
            id: function.id.clone(),
            entrypoint: function.entrypoint.clone(),
            capabilities: capabilities.clone(),
            bound_inputs: bound_inputs.iter().cloned().collect(),
            kind: CompiledPlanFunctionKind::Rhai,
            source_module: function_module.map(str::to_owned),
            script_path: source_path.to_owned(),
            abi: abi.to_owned(),
            rhai_version: Some(crate::plan::PLAN_RHAI_VERSION.to_owned()),
            script_sha256: Some(format!(
                "sha256:{}",
                hex_lower(&Sha256::digest(&asset.bytes))
            )),
            uses_today,
            script_bytes: asset.bytes.clone(),
            limits: Some(CompiledPlanFunctionLimits {
                maximum_output_bytes: function.limits.maximum_output_bytes,
                maximum_source_bytes: crate::rhai_planner::MAXIMUM_SOURCE_BYTES as u32,
                maximum_operations: function
                    .limits
                    .maximum_operations
                    .min(crate::rhai_planner::MAXIMUM_OPERATIONS),
                maximum_call_depth: crate::rhai_planner::MAXIMUM_CALL_DEPTH as u16,
                maximum_expression_depth: crate::rhai_planner::MAXIMUM_EXPRESSION_DEPTH as u16,
                maximum_string_bytes: crate::rhai_planner::MAXIMUM_STRING_BYTES as u32,
                maximum_array_items: crate::rhai_planner::MAXIMUM_ARRAY_ITEMS as u16,
                maximum_map_entries: crate::rhai_planner::MAXIMUM_MAP_ENTRIES as u16,
                maximum_modules: 0,
            }),
            writes,
            refusals,
        },
        (effects, target_uses, ids),
    ))
}

fn compile_requirements(
    action: &ActionSource,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &BTreeMap<String, CompiledEntity>,
    target_uses: &[CompiledActionTargetUse],
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledCommitGuard> {
    if action.commit_guards.targets.len() > usize::from(MAX_PLAN_FIELD_MUTATIONS)
        || serde_json::to_vec(&action.commit_guards.targets)
            .map_or(true, |bytes| bytes.len() > MAX_PLAN_SNAPSHOT_BYTES as usize)
    {
        errors.push(Diagnostic::error(
            "breg.action.commit-guards.targets-bounds",
            "actions[].commitGuards.targets",
            "action requirements exceed the supported count or byte ceiling",
        ));
        return Vec::new();
    }
    let input_sources: Vec<ActionInputSource> = inputs
        .values()
        .map(|input| ActionInputSource {
            id: input.id.clone(),
            api_name: Some(input.api_name.clone()),
            field_type: input.field_type.clone(),
            pattern: input.pattern.clone(),
            required: input.required,
            required_when: input.required_when.clone(),
            allowed_when: input.allowed_when.clone(),
            classification: input.classification,
            title_field: None,
            label: None,
            description: None,
        })
        .collect();
    let mut compiled: Vec<CompiledCommitGuard> = Vec::new();
    for (index, requirement) in action.commit_guards.targets.iter().enumerate() {
        let root = format!("actions.{}.commitGuards.targets[{index}]", action.id);
        if let Some(reason) = &requirement.reason {
            validate_id(reason, &format!("{root}.reason"), errors);
        }
        if let Some(label) = &requirement.label {
            if requirement.reason.is_none() {
                errors.push(Diagnostic::error(
                    "breg.action.commit-guards.label-requires-reason",
                    format!("{root}.label"),
                    "a guard label is the text of the refusal that names the guard's reason, so it requires a reason",
                ));
            }
            if label.trim().is_empty()
                || label.len() > MAXIMUM_GUARD_LABEL_BYTES
                || label.chars().any(char::is_control)
            {
                errors.push(Diagnostic::error(
                    "breg.action.commit-guards.label-invalid",
                    format!("{root}.label"),
                    "a guard label must be non-empty display text of at most 256 bytes without control characters",
                ));
            }
        }
        let Some(input) = inputs.get(requirement.input.as_str()) else {
            errors.push(Diagnostic::error(
                "breg.action.commit-guards.targets-input-unknown",
                format!("{root}.input"),
                "an action requirement must name a declared reference input",
            ));
            continue;
        };
        let FieldTypeSource::Reference { target, .. } = &input.field_type else {
            errors.push(Diagnostic::error(
                "breg.action.commit-guards.targets-reference-required",
                format!("{root}.input"),
                "an action requirement must name a required reference input used by its effects",
            ));
            continue;
        };
        if !input.required || !target_uses.iter().any(|target_use| {
            target_use.entity_id == *target
                && matches!(&target_use.source, CompiledActionTargetUseSource::Input { input } if input == &requirement.input)
        }) {
            errors.push(Diagnostic::error(
                "breg.action.commit-guards.targets-reference-required",
                format!("{root}.input"),
                "an action requirement must name a required reference input used by its effects",
            ));
            continue;
        }
        if requirement.revision.is_some() {
            let revision_is_bound = action.is_proposal()
                || target_uses.iter().any(|target| {
                    target.condition_required
                        && matches!(&target.source,
                    CompiledActionTargetUseSource::Input { input } if input == &requirement.input)
                });
            if !revision_is_bound
                || requirement.reason.is_some()
                || requirement.label.is_some()
                || requirement.when.is_some()
            {
                errors.push(Diagnostic::error(
                    "breg.action.guard-revision-invalid",
                    format!("{root}.revision"),
                    "revision: unchanged requires a frozen Proposal or a bound immediate target condition and no field predicate",
                ));
            } else {
                let candidate = CompiledCommitGuard {
                    input: requirement.input.clone(),
                    reason: None,
                    label: None,
                    entity_id: target.clone(),
                    revision_unchanged: true,
                    when: None,
                    field_types: BTreeMap::new(),
                };
                if compiled.iter().any(|existing| {
                    existing.input == candidate.input
                        && existing.revision_unchanged == candidate.revision_unchanged
                        && existing.when == candidate.when
                }) {
                    errors.push(Diagnostic::error(
                        "breg.action.commit-guards.targets-duplicate",
                        root,
                        "action requirements must not duplicate the same target guard",
                    ));
                } else {
                    compiled.push(candidate);
                }
            }
            continue;
        }
        let Some(when) = &requirement.when else {
            errors.push(Diagnostic::error(
                "breg.action.commit-guards.targets-value-invalid",
                root,
                "a guard target must declare either `when` or `revision: unchanged`",
            ));
            continue;
        };
        let Some(entity) = entities.get(target) else {
            continue;
        };
        let Some(checked) = crate::predicate::check_guard_when(
            when,
            entity,
            &input_sources,
            &format!("{root}.when"),
            errors,
        ) else {
            continue;
        };
        let field_types = checked
            .referenced_subjects
            .iter()
            .filter_map(|id| {
                entity
                    .fields
                    .get(id)
                    .map(|f| (id.clone(), f.field_type.clone()))
            })
            .collect();
        let candidate = CompiledCommitGuard {
            input: requirement.input.clone(),
            reason: requirement.reason.clone(),
            label: requirement.label.clone(),
            entity_id: target.clone(),
            revision_unchanged: false,
            when: Some(checked.expr),
            field_types,
        };
        if compiled.iter().any(|existing| {
            existing.input == candidate.input
                && existing.revision_unchanged == candidate.revision_unchanged
                && existing.when == candidate.when
        }) {
            errors.push(Diagnostic::error(
                "breg.action.commit-guards.targets-duplicate",
                root,
                "action requirements must not duplicate the same target guard",
            ));
        } else {
            compiled.push(candidate);
        }
    }
    // The order decides which refusal is named first. A revision guard reads no
    // field and comes first. Guards on the same field keep their authored order.
    compiled.sort_by(|left, right| {
        left.input
            .cmp(&right.input)
            .then_with(|| left.field_types.keys().cmp(right.field_types.keys()))
    });
    compiled
}

/// The rules that make a write without a caller condition safe. A guard is
/// evaluated against the locked current row, so a second, stale write fails
/// exactly when the first write falsified a guard. Every record the Action
/// patches therefore needs a guard its own write makes false, and the write
/// may carry no value the caller chose, because a caller value read from a
/// stale view would silently overwrite a concurrent update.
fn validate_current_revision(
    action: &ActionSource,
    requires: &[CompiledCommitGuard],
    effects: &[CompiledPlanEffect],
    function_plan: bool,
    errors: &mut Vec<Diagnostic>,
) {
    if requires.iter().any(|guard| guard.revision_unchanged) {
        errors.push(Diagnostic::error(
            "breg.action.concurrency-revision-guard",
            "actions[].commitGuards.targets[].revision",
            &format!(
                "Action `{}` uses concurrency: current-revision, which sends no condition, so it cannot require revision: unchanged",
                action.id
            ),
        ));
    }
    // Final value each patched record's fields take, keyed by reference input.
    let mut patched =
        BTreeMap::<&str, BTreeMap<String, Option<registry_platform_predicate::ScalarValue>>>::new();
    for effect in effects {
        let CompiledPlanTargetBinding::Existing { input } = &effect.target.binding else {
            continue;
        };
        if function_plan {
            errors.push(Diagnostic::error(
                "breg.action.concurrency-caller-value",
                "actions[].plan",
                &format!(
                    "Action `{}` uses concurrency: current-revision, and a scripted Action Plan writes values computed from the caller's inputs into an existing record",
                    action.id
                ),
            ));
            continue;
        }
        let fields = patched.entry(input.as_str()).or_default();
        for mutation in &effect.mutations {
            match mutation {
                CompiledPlanMutation::Set {
                    field,
                    value: CompiledPlanValue::Literal { value },
                } => {
                    if let Some(scalar) = registry_platform_predicate::ScalarValue::from_json(value)
                    {
                        fields.insert(field.clone(), Some(scalar));
                    }
                }
                CompiledPlanMutation::Clear { field } => {
                    fields.insert(field.clone(), None);
                }
                CompiledPlanMutation::Set { field, .. } => errors.push(Diagnostic::error(
                    "breg.action.concurrency-caller-value",
                    "actions[].plan.effects[].set",
                    &format!(
                        "effect `{}` sets field `{field}` of an existing record from a caller value, which concurrency: current-revision does not allow. Set a constant with `value`, or use the default concurrency",
                        effect.id
                    ),
                )),
            }
        }
    }
    for (input, fields) in patched {
        let falsified = requires.iter().any(|guard| {
            if guard.input != input {
                return false;
            }
            let Some(when) = &guard.when else {
                return false;
            };
            let subject_types = guard
                .field_types
                .iter()
                .map(|(k, v)| (k.clone(), crate::predicate::breg_neutral_type(v)))
                .collect();
            registry_platform_predicate::partial_eval_const(when, &subject_types, &fields)
                == Some(false)
        });
        if !falsified {
            errors.push(Diagnostic::error(
                "breg.action.concurrency-guard-missing",
                "actions[].commitGuards.targets",
                &format!(
                    "Action `{}` uses concurrency: current-revision and patches the record of input `{input}`, so it needs a guard on that input that its own write makes false",
                    action.id
                ),
            ));
        }
    }
}

fn compile_inputs(
    source: &[ActionInputSource],
    path: &str,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledActionInput> {
    let mut ids = BTreeSet::new();
    let mut api_names = BTreeSet::new();
    let mut inputs = Vec::new();
    let id_path = format!("{path}.id");
    let api_name_path = format!("{path}.apiName");
    for input in source {
        validate_id(&input.id, &id_path, errors);
        if reserved_logical_name(&input.id) {
            errors.push(Diagnostic::error(
                "breg.action.input-id-reserved",
                &id_path,
                "an action input identifier collides with a reserved Registry field",
            ));
        }
        if !ids.insert(input.id.as_str()) {
            errors.push(Diagnostic::error(
                "breg.action.input-id-duplicate",
                &id_path,
                "action input identifiers must be duplicate-free",
            ));
        }
        let api_name = input
            .api_name
            .clone()
            .unwrap_or_else(|| default_api_name(&input.id));
        if !valid_api_name(&api_name) || reserved_logical_name(&api_name) {
            errors.push(Diagnostic::error(
                "breg.action.input-api-name-invalid",
                &api_name_path,
                "an action input API name must be a non-reserved lower camelCase identifier",
            ));
        }
        if !api_names.insert(api_name.clone()) {
            errors.push(Diagnostic::error(
                "breg.action.input-api-name-duplicate",
                &api_name_path,
                "action input API names must be unique within the action",
            ));
        }
        validate_field_type_bounds(&input.field_type, path, errors);
        if let Some(pattern) = &input.pattern {
            if !matches!(
                input.field_type,
                FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
            ) {
                errors.push(Diagnostic::error(
                    "breg.action.input-pattern-type-unsupported",
                    format!("{path}.pattern"),
                    "pattern requires a string or text action input",
                ));
            } else if !crate::compiler::native_pattern_within_bounds(pattern) {
                errors.push(Diagnostic::error(
                    "breg.action.input-pattern-bounds-invalid",
                    format!("{path}.pattern"),
                    "PostgreSQL pattern must be at most 4096 UTF-8 bytes and contain no NUL; syntax is validated by PostgreSQL",
                ));
            }
        }
        if let FieldTypeSource::Reference { target, .. } = &input.field_type {
            if !entities.contains_key(target) {
                errors.push(Diagnostic::error(
                    "breg.action.input-reference-target-unknown",
                    format!("{path}.target"),
                    "an action reference input target does not resolve",
                ));
            }
        }
        inputs.push(CompiledActionInput {
            id: input.id.clone(),
            api_name,
            field_type: input.field_type.clone(),
            pattern: input.pattern.clone(),
            required: input.required,
            required_when: input.required_when.clone(),
            allowed_when: input.allowed_when.clone(),
            derived_required_when: None,
            derived_allowed_when: None,
            classification: input.classification,
            display: input.display(),
        });
    }
    let mut rules: Vec<(&str, &str, &registry_platform_predicate::PredicateExpr)> = Vec::new();
    for input in source {
        for (kind, expr) in [
            ("requiredWhen", input.required_when.as_ref()),
            ("allowedWhen", input.allowed_when.as_ref()),
        ] {
            let Some(expr) = expr else {
                continue;
            };
            let rule_path = format!("{path}[id={}].{kind}", input.id);
            if input.required {
                errors.push(Diagnostic::error(
                    "breg.field-rule.required-conflict",
                    &rule_path,
                    &format!(
                        "action input `{}` declares `required: true` and cannot also declare `{kind}`: remove `required: true` or `{kind}`",
                        input.id
                    ),
                ));
            }
            crate::predicate::check_action_input_rule(expr, source, &rule_path, errors);
            rules.push((input.id.as_str(), kind, expr));
        }
    }
    if !rules.is_empty() {
        crate::predicate::site::check_field_rule_cycles(
            rules,
            &ids,
            |owner, kind| format!("{path}[id={owner}].{kind}"),
            |owner| format!("{path}[id={owner}]"),
            "action input",
            errors,
        );
    }
    inputs
}

fn validate_effect_field_rules(
    action_id: &str,
    entities: &BTreeMap<String, CompiledEntity>,
    effects: &[CompiledPlanEffect],
    errors: &mut Vec<Diagnostic>,
) {
    for effect in effects {
        if !matches!(effect.operation, Operation::Create | Operation::Patch) {
            continue;
        }
        let Some(target_entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        let written: BTreeSet<&str> = effect
            .mutations
            .iter()
            .map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                    field.as_str()
                }
            })
            .collect();
        for target_field in target_entity.fields.values() {
            for (kind, expr) in target_field.field_rules() {
                let controlling = expr.subjects();
                if controlling.iter().any(|c| written.contains(c.as_str()))
                    && !written.contains(target_field.id.as_str())
                {
                    let rule_id = crate::predicate::site::field_rule_id(&target_field.id, kind);
                    let fix = if effect.operation == Operation::Create {
                        format!("add `{}` to `set` (or `clear` on patch)", target_field.id)
                    } else {
                        format!("add `{}` to `set` or `clear`", target_field.id)
                    };
                    errors.push(Diagnostic::error(
                        "breg.field-rule.governed-field-unwritten",
                        format!("actions[id={action_id}].plan.effects[id={}]", effect.id),
                        &format!(
                            "Action `{action_id}` effect `{}` writes a controlling field of rule `{rule_id}` on `{}` without writing governed field `{}`: {fix}",
                            effect.id, target_entity.id, target_field.id
                        ),
                    ));
                }
            }
        }
    }
}

fn derive_input_rules(
    effects: &[CompiledPlanEffect],
    entities: &BTreeMap<String, CompiledEntity>,
) -> BTreeMap<
    String,
    (
        Option<registry_platform_predicate::PredicateExpr>,
        Option<registry_platform_predicate::PredicateExpr>,
    ),
> {
    let mut derived_req: BTreeMap<String, Vec<registry_platform_predicate::PredicateExpr>> =
        BTreeMap::new();
    let mut derived_allow: BTreeMap<String, Vec<registry_platform_predicate::PredicateExpr>> =
        BTreeMap::new();
    for effect in effects {
        if effect.operation != Operation::Create {
            continue;
        }
        let Some(target_entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        let mut input_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for mutation in &effect.mutations {
            if let CompiledPlanMutation::Set {
                value: CompiledPlanValue::FromInput { input },
                ..
            } = mutation
            {
                *input_counts.entry(input.as_str()).or_default() += 1;
            }
        }
        let mut field_to_input = BTreeMap::new();
        for mutation in &effect.mutations {
            if let CompiledPlanMutation::Set {
                field,
                value: CompiledPlanValue::FromInput { input },
            } = mutation
            {
                if input_counts.get(input.as_str()).copied() == Some(1) {
                    field_to_input.insert(field.clone(), input.clone());
                }
            }
        }
        for (field_id, input_id) in &field_to_input {
            let Some(target_field) = target_entity.fields.get(field_id) else {
                continue;
            };
            if let Some(expr) = &target_field.required_when {
                if let Some(remapped) =
                    crate::predicate::site::remap_predicate_subjects(expr, &field_to_input)
                {
                    derived_req
                        .entry(input_id.clone())
                        .or_default()
                        .push(remapped);
                }
            }
            if let Some(expr) = &target_field.allowed_when {
                if let Some(remapped) =
                    crate::predicate::site::remap_predicate_subjects(expr, &field_to_input)
                {
                    derived_allow
                        .entry(input_id.clone())
                        .or_default()
                        .push(remapped);
                }
            }
        }
    }
    let all_inputs: BTreeSet<String> = derived_req
        .keys()
        .chain(derived_allow.keys())
        .cloned()
        .collect();
    all_inputs
        .into_iter()
        .map(|id| {
            let req = derived_req.remove(&id).and_then(combine_predicates_any_of);
            let allow = derived_allow
                .remove(&id)
                .and_then(crate::predicate::site::combine_predicates_all_of);
            (id, (req, allow))
        })
        .collect()
}

/// Combine derived `requiredWhen` predicates across `create` effects with
/// `anyOf`, flattening top-level `anyOf` groups and deduplicating structurally
/// identical canonicalized clauses.
fn combine_predicates_any_of(
    exprs: Vec<registry_platform_predicate::PredicateExpr>,
) -> Option<registry_platform_predicate::PredicateExpr> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for expr in exprs {
        let clauses = match expr {
            registry_platform_predicate::PredicateExpr::AnyOf(items) => items,
            single => vec![single],
        };
        for clause in clauses {
            let canonical = clause.canonicalized();
            let key = serde_json::to_string(&crate::predicate::site::canonical_predicate_value(
                &canonical,
            ))
            .unwrap_or_default();
            if seen.insert(key) {
                unique.push(canonical);
            }
        }
    }
    match unique.len() {
        0 => None,
        1 => unique.pop(),
        _ => Some(registry_platform_predicate::PredicateExpr::AnyOf(unique)),
    }
}

fn compile_additional_forms(
    action_id: &str,
    proposal: &ProposalPolicySource,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) -> BTreeMap<String, crate::model::CompiledAdditionalForm> {
    if proposal.additional_forms.is_empty() {
        return BTreeMap::new();
    }
    let path = format!("actions[id={action_id}].execution.proposal.additionalForms");
    if matches!(proposal.review, ProposalReviewSource::None {}) {
        errors.push(Diagnostic::error(
            "breg.additional-form.review-required",
            &path,
            "additional forms require review.type: required; configure required review or remove additionalForms",
        ));
    }
    if proposal.additional_forms.len() > MAXIMUM_ADDITIONAL_FORMS {
        errors.push(Diagnostic::error(
            "breg.additional-form.count",
            &path,
            &format!("declare at most {MAXIMUM_ADDITIONAL_FORMS} additional forms"),
        ));
    }
    let mut additional_forms = BTreeMap::new();
    for (id, form) in &proposal.additional_forms {
        let inputs = format!("{path}.{id}.inputs");
        if !(1..=MAXIMUM_ADDITIONAL_FORM_INPUTS).contains(&form.inputs.len()) {
            errors.push(Diagnostic::error(
                "breg.additional-form.input-count",
                &inputs,
                &format!(
                    "declare from 1 to {MAXIMUM_ADDITIONAL_FORM_INPUTS} inputs per additional form"
                ),
            ));
        }
        for (index, input) in form.inputs.iter().enumerate() {
            if matches!(
                input.field_type,
                FieldTypeSource::Reference { .. }
                    | FieldTypeSource::Crs84Point { .. }
                    | FieldTypeSource::Crs84Polygon { .. }
                    | FieldTypeSource::Structured { .. }
                    | FieldTypeSource::VocabularyCode { .. }
            ) {
                errors.push(Diagnostic::error(
                    "breg.additional-form.input-type",
                    format!("{inputs}[{index}].type"),
                    "choose boolean, string, text, int64, decimal, date, timestamp, or uuid",
                ));
            }
            if input.pattern.is_some() {
                errors.push(Diagnostic::error(
                    "breg.additional-form.input-pattern",
                    format!("{inputs}[{index}].pattern"),
                    "remove the PostgreSQL pattern from the additional-form input",
                ));
            }
        }
        let fields = compile_inputs(&form.inputs, &format!("{inputs}[]"), entities, errors);
        if !(1..=32).contains(&form.maximum_count) {
            errors.push(Diagnostic::error(
                "breg.additional-form.maximum-count",
                format!("{path}.{id}.maximumCount"),
                "allow between 1 and 32 entries per submission",
            ));
        }
        additional_forms.insert(
            id.clone(),
            crate::model::CompiledAdditionalForm {
                maximum_count: form.maximum_count,
                inputs: fields,
            },
        );
    }
    additional_forms
}

/// Binds each file an Action request carries to the record slot one create
/// effect fills. Only an immediate fixed-plan Action without Evidence or a
/// timer can carry files: every other immediate path has no request to take
/// them from, or commits outside the request's own transaction. A Proposal
/// Action carries no request files. Its effects promote Proposal files
/// instead, and `compile_attachment_promotions` checks them.
fn compile_action_attachments(
    action: &ActionSource,
    inputs: &[CompiledActionInput],
    entities: &BTreeMap<String, CompiledEntity>,
    timer_actions: &BTreeSet<String>,
    errors: &mut Vec<Diagnostic>,
) -> BTreeMap<String, CompiledActionAttachment> {
    let mut compiled = BTreeMap::new();
    let declared = action
        .effects()
        .iter()
        .any(|effect| !effect.attachments.is_empty());
    if !declared || action.is_proposal() {
        return compiled;
    }
    let base = format!("actions[id={}].plan.effects", action.id);
    if !action.evidence.is_empty()
        || !action.commit_guards.evidence.is_empty()
        || timer_actions.contains(&action.id)
    {
        errors.push(Diagnostic::error(
            "breg.action.attachment-invalid",
            &base,
            "only an immediate Action without Evidence or a timer can attach request files to records",
        ));
    }
    let input_names = inputs
        .iter()
        .flat_map(|input| [input.id.clone(), input.api_name.clone()])
        .collect::<BTreeSet<_>>();
    for (index, effect) in action.effects().iter().enumerate() {
        if effect.attachments.is_empty() {
            continue;
        }
        let effect_id = effective_action_effect_id(effect, index);
        let path = format!("{base}[id={effect_id}].attachments");
        let entity = match (&effect.operation, &effect.target.entity) {
            (Operation::Create, Some(entity_id)) => entities.get(entity_id),
            _ => None,
        };
        let Some(entity) = entity else {
            errors.push(Diagnostic::error(
                "breg.action.attachment-invalid",
                &path,
                "only a create effect on a declared record type can attach files",
            ));
            continue;
        };
        for (slot_id, source) in &effect.attachments {
            let slot_path = format!("{path}[slot={slot_id}]");
            let Some(slot) = entity.attachments.get(slot_id) else {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &slot_path,
                    "an effect attachment must name a slot the target record type declares",
                ));
                continue;
            };
            let name = &source.from_attachment;
            if input_names.contains(name) {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    format!("{slot_path}.fromAttachment"),
                    "an Action attachment name must not collide with an Action input",
                ));
                continue;
            }
            let attachment = CompiledActionAttachment {
                effect_id: effect_id.clone(),
                entity_id: entity.id.clone(),
                slot_id: slot.id.clone(),
                maximum_bytes: slot.maximum_bytes,
                content_types: slot.content_types.clone(),
            };
            if compiled.insert(name.clone(), attachment).is_some() {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    format!("{slot_path}.fromAttachment"),
                    "each Action attachment fills exactly one record slot",
                ));
            }
        }
    }
    if compiled.len() > crate::contract::MAX_ATTACHMENT_SLOTS {
        errors.push(Diagnostic::error(
            "breg.action.attachment-invalid",
            &base,
            "an Action request carries at most eight attachments",
        ));
    }
    compiled
}

/// Binds each Proposal file an effect promotes to the record slot it fills.
/// The record slot must hold every file the Proposal slot can hold, so a
/// promotion never narrows what the Proposal accepted. One record slot of one
/// record takes at most one promotion.
fn compile_attachment_promotions(
    action: &ActionSource,
    effects: &[CompiledPlanEffect],
    proposal_slots: &BTreeMap<String, crate::model::CompiledAttachmentSlot>,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) -> Vec<crate::model::CompiledAttachmentPromotion> {
    let mut promotions = Vec::new();
    let mut filled = BTreeSet::new();
    let base = format!("actions[id={}].plan.effects", action.id);
    for (index, effect) in action.effects().iter().enumerate() {
        if effect.attachments.is_empty() {
            continue;
        }
        let effect_id = effective_action_effect_id(effect, index);
        let path = format!("{base}[id={effect_id}].attachments");
        let compiled = effects.iter().find(|compiled| compiled.id == effect_id);
        let entity = compiled
            .filter(|compiled| matches!(compiled.operation, Operation::Create | Operation::Patch))
            .and_then(|compiled| entities.get(&compiled.target.entity_id));
        let (Some(compiled), Some(entity)) = (compiled, entity) else {
            errors.push(Diagnostic::error(
                "breg.action.attachment-invalid",
                &path,
                "only a create or patch effect on a declared record type can promote a Proposal file",
            ));
            continue;
        };
        let target = write_target_binding_key(&compiled.target, &effect_id);
        for (slot_id, source) in &effect.attachments {
            let slot_path = format!("{path}[slot={slot_id}]");
            let from_path = format!("{slot_path}.fromAttachment");
            let Some(slot) = entity.attachments.get(slot_id) else {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &slot_path,
                    "an effect attachment must name a slot the target record type declares",
                ));
                continue;
            };
            let Some(from) = proposal_slots.get(&source.from_attachment) else {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &from_path,
                    "a promotion must name a Proposal attachment slot the Action declares",
                ));
                continue;
            };
            if let Some(content_type) = from
                .content_types
                .iter()
                .find(|content_type| !slot.content_types.contains(content_type))
            {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &from_path,
                    &format!(
                        "the record slot does not accept the content type {content_type} that the Proposal slot accepts"
                    ),
                ));
                continue;
            }
            if from.maximum_bytes > slot.maximum_bytes {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &from_path,
                    "the Proposal slot accepts files larger than the record slot holds",
                ));
                continue;
            }
            // Classifications are ordered, so a promoted file's label never
            // drops. Who reads it is decided by the record grants.
            if slot.classification < from.classification {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &from_path,
                    "the record slot is less restricted than the Proposal slot it takes the file from",
                ));
                continue;
            }
            if !filled.insert((target.clone(), slot.id.clone())) {
                errors.push(Diagnostic::error(
                    "breg.action.attachment-invalid",
                    &slot_path,
                    "an Action cannot promote into one record slot of one record more than once",
                ));
                continue;
            }
            promotions.push(crate::model::CompiledAttachmentPromotion {
                effect_id: effect_id.clone(),
                entity_id: entity.id.clone(),
                slot_id: slot.id.clone(),
                from_attachment: from.id.clone(),
                maximum_bytes: slot.maximum_bytes,
                content_types: slot.content_types.clone(),
            });
        }
    }
    promotions
}

fn compile_effects(
    action: &ActionSource,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) -> Option<CompiledEffectSet> {
    let mut effect_ids = BTreeSet::new();
    let mut create_targets = BTreeMap::new();
    for (index, effect) in action.effects().iter().enumerate() {
        let id = effective_action_effect_id(effect, index);
        validate_id(&id, "actions[].plan.effects[].id", errors);
        if !effect_ids.insert(id.clone()) {
            errors.push(Diagnostic::error(
                "breg.action.effect-id-duplicate",
                "actions[].plan.effects[].id",
                "Action effect identifiers must be duplicate-free",
            ));
        }
        if effect.operation == Operation::Create {
            if effect.id.is_none() {
                errors.push(Diagnostic::error(
                    "breg.action.effect-create-id-required",
                    "actions[].plan.effects[].id",
                    "create effects require an explicit identifier for reserved-record references",
                ));
            }
            if let Some(entity_id) = &effect.target.entity {
                create_targets.insert(id, entity_id.clone());
            }
        }
    }

    let mut compiled_by_id = Vec::new();
    let mut writes = BTreeMap::new();
    let mut target_uses = BTreeMap::<(String, String, Operation), CompiledActionTargetUse>::new();
    for (index, effect) in action.effects().iter().enumerate() {
        let id = effective_action_effect_id(effect, index);
        let Some(target) = compile_target(inputs, entities, action, effect, errors) else {
            continue;
        };
        let Some(target_entity) = entities.get(&target.entity_id) else {
            continue;
        };
        let generates_create_field = effect.operation == Operation::Create
            && target_entity.generated_fields().next().is_some();
        if effect.set.is_empty() && effect.clear.is_empty() && !generates_create_field {
            errors.push(Diagnostic::error(
                "breg.action.effect-empty",
                "actions[].plan.effects[]",
                "an Action effect must set or clear at least one field",
            ));
        }
        let mut mutations = Vec::new();
        let mut depends_on = BTreeSet::new();
        let effect_selector = match &effect.id {
            Some(effect_id) => format!("id={effect_id}"),
            None => index.to_string(),
        };
        for (field, value) in &effect.set {
            let Some(target_field) = target_entity.fields.get(field) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-unknown",
                    "actions[].plan.effects[].set",
                    "an Action effect writes an unknown stored target field",
                ));
                continue;
            };
            if target_field.generate.is_some() {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-generated",
                    "actions[].plan.effects[].set",
                    "an Action effect cannot set a server-generated identifier",
                ));
                continue;
            }
            if effect.operation == Operation::Patch
                && target_entity.is_generated_identifier_immutable(field)
            {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-generated-scope",
                    "actions[].plan.effects[].set",
                    "an Action effect cannot patch a field that scopes a generated identifier",
                ));
                continue;
            }
            if action.is_proposal() && target_field.encryption.is_some() {
                refuse_proposal_encrypted_field(
                    &action.id,
                    &target_entity.id,
                    field,
                    format!(
                        "actions[id={}].plan.effects[{effect_selector}].set.{field}",
                        action.id
                    ),
                    errors,
                );
            }
            if let Some(input) = value.from_field.as_ref().filter(|input| {
                target_field.required
                    && value.value.is_none()
                    && value.from_effect.is_none()
                    && value.on_missing.is_none()
                    && inputs
                        .get(input.as_str())
                        .is_some_and(|input| !input.required)
            }) {
                errors.push(Diagnostic::error(
                    "breg.action.effect-value-nullable",
                    format!(
                        "actions[id={}].plan.effects[{effect_selector}].set.{field}",
                        action.id
                    ),
                    &format!("Action `{}` sets the required field `{field}` of Record type `{}` from the optional input `{input}`; write `required: true` on the input, or make the field optional (`onMissing: clear` clears only an optional field)", action.id, target_entity.id),
                ));
            }
            let compiled = if value.from_system.is_some() || value.on_missing.is_some() {
                approval::compile_patch_value(action, effect, target_field, value, inputs, errors)
            } else {
                compile_value(
                    inputs,
                    field,
                    &target_field.field_type,
                    target_field.required,
                    value,
                    &create_targets,
                    errors,
                )
            };
            if let Some(compiled) = compiled {
                if let CompiledPlanValue::FromEffect { effect, .. } = &compiled {
                    depends_on.insert(effect.clone());
                }
                if let CompiledPlanValue::FromInput { input } = &compiled {
                    remember_link_reference_use(input, inputs, &mut target_uses);
                }
                mutations.push(CompiledPlanMutation::Set {
                    field: field.clone(),
                    value: compiled,
                });
                remember_write(
                    &mut writes,
                    &target,
                    field,
                    &id,
                    &format!("actions[].plan.effects[effect={id}].set.{field}"),
                    errors,
                );
            }
        }
        for field in &effect.clear {
            let Some(target_field) = target_entity.fields.get(field) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-unknown",
                    "actions[].plan.effects[].clear",
                    "an Action effect clears an unknown stored target field",
                ));
                continue;
            };
            if target_field.generate.is_some() {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-generated",
                    "actions[].plan.effects[].clear",
                    "an Action effect cannot clear a server-generated identifier",
                ));
                continue;
            }
            if effect.operation == Operation::Patch
                && target_entity.is_generated_identifier_immutable(field)
            {
                errors.push(Diagnostic::error(
                    "breg.action.effect-field-generated-scope",
                    "actions[].plan.effects[].clear",
                    "an Action effect cannot patch a field that scopes a generated identifier",
                ));
                continue;
            }
            if action.is_proposal() && target_field.encryption.is_some() {
                refuse_proposal_encrypted_field(
                    &action.id,
                    &target_entity.id,
                    field,
                    format!(
                        "actions[id={}].plan.effects[{effect_selector}].clear[field={field}]",
                        action.id
                    ),
                    errors,
                );
            }
            if effect.operation == Operation::Create {
                errors.push(Diagnostic::error(
                    "breg.action.effect-clear-on-create",
                    "actions[].plan.effects[].clear",
                    "create effects cannot clear target fields",
                ));
            }
            if target_field.required {
                errors.push(Diagnostic::error(
                    "breg.action.effect-clear-required",
                    "actions[].plan.effects[].clear",
                    "required target fields cannot be cleared",
                ));
            }
            mutations.push(CompiledPlanMutation::Clear {
                field: field.clone(),
            });
            remember_write(
                &mut writes,
                &target,
                field,
                &id,
                &format!("actions[].plan.effects[effect={id}].clear"),
                errors,
            );
        }
        remember_effect_use(&id, effect.operation, &target, &mutations, &mut target_uses);
        compiled_by_id.push(CompiledPlanEffect {
            id,
            target,
            operation: effect.operation,
            mutations,
            depends_on,
        });
    }

    let ordered = order_effects(compiled_by_id, errors)?;
    validate_required_create_fields(entities, &ordered, errors);
    validate_effect_field_rules(&action.id, entities, &ordered, errors);
    let result_effects = ordered.iter().map(|effect| effect.id.clone()).collect();
    let conditioned_inputs = target_uses
        .values()
        .filter(|use_| use_.condition_required)
        .filter_map(|use_| match &use_.source {
            CompiledActionTargetUseSource::Input { input } => {
                Some((use_.entity_id.clone(), input.clone()))
            }
            CompiledActionTargetUseSource::Effect { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let mut target_uses = target_uses
        .into_values()
        .filter(|use_| {
            use_.condition_required
                || match &use_.source {
                    CompiledActionTargetUseSource::Input { input } => {
                        !conditioned_inputs.contains(&(use_.entity_id.clone(), input.clone()))
                    }
                    CompiledActionTargetUseSource::Effect { .. } => true,
                }
        })
        .collect::<Vec<_>>();
    target_uses.sort_by(|left, right| {
        (&left.entity_id, left.operation, &left.fields).cmp(&(
            &right.entity_id,
            right.operation,
            &right.fields,
        ))
    });
    Some((ordered, target_uses, result_effects))
}

fn refuse_proposal_encrypted_field(
    action_id: &str,
    entity_id: &str,
    field_id: &str,
    path: impl Into<String>,
    errors: &mut Vec<Diagnostic>,
) {
    errors.push(
        Diagnostic::error(
            "breg.proposal.effect-field-encrypted",
            path,
            &format!(
                "Proposal Action `{action_id}` cannot write encrypted field `{field_id}` of Record type `{entity_id}`; keep `{field_id}` encrypted and remove it from this Proposal effect, or write it through an immediate Action when the operation does not require a Proposal or review"
            ),
        )
        .with_related(
            format!("recordTypes[id={entity_id}].fields[id={field_id}].encrypted"),
            "the target field is declared encrypted here",
        ),
    );
}

fn compile_target(
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &BTreeMap<String, CompiledEntity>,
    action: &ActionSource,
    effect: &ActionEffectSource,
    errors: &mut Vec<Diagnostic>,
) -> Option<CompiledPlanTarget> {
    if !matches!(effect.operation, Operation::Create | Operation::Patch) {
        errors.push(Diagnostic::error(
            "breg.action.effect-operation-unsupported",
            "actions[].plan.effects[].operation",
            "Action effects can only create or patch target records",
        ));
        return None;
    }
    match (
        &effect.target.entity,
        &effect.target.from_field,
        effect.operation,
    ) {
        (Some(entity_id), None, Operation::Create) => {
            let Some(entity) = entities.get(entity_id) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-target-unknown",
                    "actions[].plan.effects[].target.entity",
                    "an Action create target refers to an unknown Record type",
                ));
                return None;
            };
            validate_mutable_target(entity, Operation::Create, action.is_proposal(), errors)?;
            Some(CompiledPlanTarget {
                entity_id: entity_id.clone(),
                binding: CompiledPlanTargetBinding::Create,
            })
        }
        (None, Some(input_id), Operation::Patch) => {
            let Some(input) = inputs.get(input_id.as_str()) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-target-input-unknown",
                    "actions[].plan.effects[].target.fromInput",
                    "an Action patch target must refer to a declared reference input",
                ));
                return None;
            };
            let FieldTypeSource::Reference { target, .. } = &input.field_type else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-target-reference-required",
                    "actions[].plan.effects[].target.fromInput",
                    "an Action patch target must refer to a reference input",
                ));
                return None;
            };
            if !input.required
                && matches!(action.plan, crate::contract::ActionPlanSource::Fixed { .. })
            {
                errors.push(Diagnostic::error(
                    "breg.action.effect-target-required",
                    "actions[].plan.effects[].target.fromInput",
                    &format!("an Action patch target must refer to a required reference input; add `required: true` to input `{input_id}`"),
                ));
            }
            let entity = entities.get(target)?;
            validate_mutable_target(entity, Operation::Patch, action.is_proposal(), errors)?;
            Some(CompiledPlanTarget {
                entity_id: target.clone(),
                binding: CompiledPlanTargetBinding::Existing {
                    input: input_id.clone(),
                },
            })
        }
        _ => {
            errors.push(Diagnostic::error(
                "breg.action.effect-target-invalid",
                "actions[].plan.effects[].target",
                "create effects must name a Record type with `recordType` and patch effects must name one reference input with `fromInput`",
            ));
            None
        }
    }
}

fn validate_mutable_target(
    entity: &CompiledEntity,
    operation: Operation,
    proposal: bool,
    errors: &mut Vec<Diagnostic>,
) -> Option<()> {
    if operation == Operation::Patch
        && entity.mutation_mode == crate::contract::MutationMode::CreateOnly
    {
        errors.push(Diagnostic::error(
            "breg.action.effect-operation-unavailable",
            "actions[].plan.effects[].operation",
            "Actions cannot patch a create-only Record type",
        ));
        return None;
    }
    if !proposal
        && entity
            .change_control
            .as_ref()
            .is_some_and(|control| control.required_for.contains(&operation))
    {
        errors.push(Diagnostic::error(
            "breg.action.effect-controlled-target",
            "actions[].plan.effects[].target",
            "Actions cannot target operations that require reviewed change control",
        ));
        return None;
    }
    Some(())
}

fn compile_value(
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    target_field: &str,
    target_type: &FieldTypeSource,
    target_required: bool,
    value: &ActionValueSource,
    create_targets: &BTreeMap<String, String>,
    errors: &mut Vec<Diagnostic>,
) -> Option<CompiledPlanValue> {
    if let Some(literal) = &value.value {
        if !literal.is_null() && matches!(target_type, FieldTypeSource::Reference { .. }) {
            errors.push(Diagnostic::error(
                "breg.action.effect-reference-input-required",
                format!("actions[].plan.effects[].set.{target_field}"),
                "a reference must come from a typed input or an earlier create effect so its target can be authorized",
            ));
            return None;
        }
        if value.from_field.is_some()
            || value.from_effect.is_some()
            || (literal.is_null() && target_required)
            || (!literal.is_null()
                && !crate::data::validate_field_value(
                    crate::data::FieldValue::Json(literal),
                    target_type,
                ))
        {
            errors.push(Diagnostic::error("breg.action.effect-value-invalid","actions[].plan.effects[].set","a literal must match its target field and cannot be combined with another value source"));
            return None;
        }
        return Some(CompiledPlanValue::Literal {
            value: literal.clone(),
        });
    }
    match (&value.from_field, &value.from_effect) {
        (Some(input_id), None) => {
            let Some(input) = inputs.get(input_id.as_str()) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-value-input-unknown",
                    "actions[].plan.effects[].set",
                    "`fromInput` must refer to a declared action input",
                ));
                return None;
            };
            if !compatible_field_types(&input.field_type, target_type) {
                errors.push(Diagnostic::error(
                    "breg.action.effect-value-type-mismatch",
                    format!("actions[].plan.effects[].set.{target_field}"),
                    "the type of the `fromInput` input must match the target field type",
                ));
                return None;
            }
            Some(CompiledPlanValue::FromInput {
                input: input_id.clone(),
            })
        }
        (None, Some(effect_id)) => {
            let Some(target_entity_id) = create_targets.get(effect_id) else {
                errors.push(Diagnostic::error(
                    "breg.action.effect-value-effect-unknown",
                    "actions[].plan.effects[].set",
                    "fromEffect must refer to a declared create effect",
                ));
                return None;
            };
            match target_type {
                FieldTypeSource::Reference { target, .. } if target == target_entity_id => {
                    Some(CompiledPlanValue::FromEffect {
                        effect: effect_id.clone(),
                        target_entity_id: target_entity_id.clone(),
                    })
                }
                FieldTypeSource::Reference { .. } => {
                    errors.push(Diagnostic::error(
                        "breg.action.effect-value-reference-mismatch",
                        format!("actions[].plan.effects[].set.{target_field}"),
                        "fromEffect reserved identity does not match the target reference field",
                    ));
                    None
                }
                _ => {
                    errors.push(Diagnostic::error(
                        "breg.action.effect-value-reference-required",
                        format!("actions[].plan.effects[].set.{target_field}"),
                        "fromEffect can populate only typed reference fields",
                    ));
                    None
                }
            }
        }
        _ => {
            errors.push(Diagnostic::error(
                "breg.action.effect-value-invalid",
                "actions[].plan.effects[].set",
                "effect mappings must declare exactly one of `fromInput`, `fromEffect` and `value`",
            ));
            None
        }
    }
}

fn validate_required_create_fields(
    entities: &BTreeMap<String, CompiledEntity>,
    effects: &[CompiledPlanEffect],
    errors: &mut Vec<Diagnostic>,
) {
    for effect in effects {
        if effect.operation != Operation::Create {
            continue;
        }
        let Some(entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        let written = effect
            .mutations
            .iter()
            .filter_map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, .. } => Some(field.as_str()),
                CompiledPlanMutation::Clear { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for field in entity
            .fields
            .values()
            .filter(|field| field.required && field.generate.is_none())
        {
            if !written.contains(field.id.as_str()) {
                errors.push(Diagnostic::error(
                    "breg.action.effect-create-required-field-missing",
                    "actions[].plan.effects[].set",
                    "create effects must set every required target field",
                ));
            }
        }
    }
}

fn remember_effect_use(
    effect_id: &str,
    operation: Operation,
    target: &CompiledPlanTarget,
    mutations: &[CompiledPlanMutation],
    target_uses: &mut BTreeMap<(String, String, Operation), CompiledActionTargetUse>,
) {
    let fields = mutations
        .iter()
        .map(|mutation| match mutation {
            CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                field.clone()
            }
        })
        .collect::<BTreeSet<_>>();
    let (key_id, source, condition_required) = match &target.binding {
        CompiledPlanTargetBinding::Create => (
            format!("effect:{effect_id}"),
            CompiledActionTargetUseSource::Effect {
                effect: effect_id.to_owned(),
            },
            false,
        ),
        CompiledPlanTargetBinding::Existing { input } => (
            format!("input:{input}"),
            CompiledActionTargetUseSource::Input {
                input: input.clone(),
            },
            true,
        ),
    };
    let key = (target.entity_id.clone(), key_id, operation);
    target_uses
        .entry(key)
        .and_modify(|use_| use_.fields.extend(fields.iter().cloned()))
        .or_insert_with(|| CompiledActionTargetUse {
            entity_id: target.entity_id.clone(),
            operation,
            fields,
            source,
            condition_required,
        });
}

fn remember_link_reference_use(
    input_id: &str,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    target_uses: &mut BTreeMap<(String, String, Operation), CompiledActionTargetUse>,
) {
    let Some(input) = inputs.get(input_id) else {
        return;
    };
    let FieldTypeSource::Reference { target, .. } = &input.field_type else {
        return;
    };
    let key = (target.clone(), format!("input:{input_id}"), Operation::Get);
    target_uses
        .entry(key)
        .or_insert_with(|| CompiledActionTargetUse {
            entity_id: target.clone(),
            operation: Operation::Get,
            fields: BTreeSet::new(),
            source: CompiledActionTargetUseSource::Input {
                input: input_id.to_owned(),
            },
            condition_required: false,
        });
}

fn remember_write(
    writes: &mut BTreeMap<(String, String), String>,
    target: &CompiledPlanTarget,
    field: &str,
    effect_id: &str,
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let key = (
        write_target_binding_key(target, effect_id),
        field.to_owned(),
    );
    if let Some(existing) = writes.insert(key, effect_id.to_owned()) {
        if existing != effect_id {
            errors.push(Diagnostic::error(
                "breg.action.effect-overlapping-write",
                path,
                "Action effects cannot write the same target field more than once",
            ));
        } else {
            errors.push(Diagnostic::error(
                "breg.action.effect-overlapping-write",
                path,
                "an Action effect cannot both set and clear the same target field",
            ));
        }
    }
}

fn order_effects(
    effects: Vec<CompiledPlanEffect>,
    errors: &mut Vec<Diagnostic>,
) -> Option<Vec<CompiledPlanEffect>> {
    match crate::plan::order_plan_effects(effects) {
        Ok(effects) => Some(effects),
        Err(failures) => {
            errors.extend(failures);
            None
        }
    }
}

fn validate_plan_bounds(
    path: &str,
    inputs: &[CompiledActionInput],
    entities: &BTreeMap<String, CompiledEntity>,
    effects: &[CompiledPlanEffect],
    target_uses: &[CompiledActionTargetUse],
    errors: &mut Vec<Diagnostic>,
) {
    let target_count = plan_target_count(target_uses);
    if target_count > usize::from(MAX_PLAN_TARGETS) {
        errors.push(Diagnostic::error(
            "breg.action.bounds-targets",
            path,
            "an Action plan exceeds the supported target-record ceiling",
        ));
    }
    let mutation_count: usize = effects
        .iter()
        .map(|effect| {
            let generated_fields = if effect.operation == Operation::Create {
                entities
                    .get(&effect.target.entity_id)
                    .map(|entity| entity.generated_fields().count())
                    .unwrap_or_default()
            } else {
                0
            };
            effect.mutations.len().saturating_add(generated_fields)
        })
        .sum();
    if mutation_count > usize::from(MAX_PLAN_FIELD_MUTATIONS) {
        errors.push(Diagnostic::error(
            "breg.action.bounds-field-mutations",
            path,
            "an Action plan exceeds the supported field-mutation ceiling",
        ));
    }
    match maximum_snapshot_bytes(inputs, entities, effects) {
        Some(bytes) if bytes <= u64::from(MAX_PLAN_SNAPSHOT_BYTES) => {}
        Some(_) => errors.push(Diagnostic::error(
            "breg.action.bounds-snapshot-bytes",
            path,
            "an Action plan exceeds the supported snapshot-size ceiling",
        )),
        None => errors.push(Diagnostic::error(
            "breg.action.bounds-snapshot-unknown",
            path,
            "an Action plan contains a field whose snapshot size cannot be bounded",
        )),
    }
}

fn plan_target_count(target_uses: &[CompiledActionTargetUse]) -> usize {
    target_uses
        .iter()
        .map(|use_| match &use_.source {
            CompiledActionTargetUseSource::Effect { effect } => {
                format!("effect:{}:{}", use_.entity_id, effect)
            }
            CompiledActionTargetUseSource::Input { input } => {
                format!("input:{}:{}", use_.entity_id, input)
            }
        })
        .collect::<BTreeSet<_>>()
        .len()
}

fn maximum_snapshot_bytes(
    inputs: &[CompiledActionInput],
    entities: &BTreeMap<String, CompiledEntity>,
    effects: &[CompiledPlanEffect],
) -> Option<u64> {
    let mut total = 2_u64;
    for input in inputs {
        let max = maximum_field_json_bytes(&input.field_type)?;
        total = total
            .checked_add(input.id.len() as u64 + 3)?
            .checked_add(if input.required { max } else { max.max(4) })?;
    }
    for effect in effects {
        let target = entities.get(&effect.target.entity_id)?;
        total = total
            .checked_add(effect.id.len() as u64 + effect.target.entity_id.len() as u64 + 32)?;
        for mutation in &effect.mutations {
            let field = match mutation {
                CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                    field
                }
            };
            let target_field = target.fields.get(field)?;
            let max = maximum_field_json_bytes(&target_field.field_type)?;
            let before = max.max(4);
            let after = match mutation {
                CompiledPlanMutation::Set { .. } => max,
                CompiledPlanMutation::Clear { .. } => 4,
            };
            total = total
                .checked_add(field.len() as u64 + 8)?
                .checked_add(before)?
                .checked_add(after)?;
        }
        if effect.operation == Operation::Create {
            for generated in target.generated_fields() {
                let max = maximum_field_json_bytes(&generated.field_type)?;
                total = total
                    .checked_add(generated.id.len() as u64 + 8)?
                    .checked_add(max.max(4))?
                    .checked_add(max)?;
            }
        }
    }
    Some(total)
}

fn compile_permissions(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
    target_uses: &[CompiledActionTargetUse],
    result_effects: &BTreeSet<String>,
    hook_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledActionPermission> {
    let mut grants = Vec::new();
    let mut profile_action = BTreeSet::new();
    for profile in profiles {
        for grant in profile
            .permissions
            .actions
            .iter()
            .filter(|grant| grant.action == action.id)
        {
            if !profile_action.insert((profile.id.as_str(), action.id.as_str())) {
                errors.push(Diagnostic::error(
                    "breg.action.permission-duplicate",
                    "project.accessProfiles[].permissions.actions[].action",
                    "an access profile cannot grant the same action more than once",
                ));
            }
            crate::consent::validate_action_permission(profile, grant, entities, errors);
            if *grant.operations
                != BTreeSet::from([if action.is_proposal() {
                    Operation::Start
                } else {
                    Operation::Invoke
                }])
            {
                errors.push(Diagnostic::error(
                    "breg.action.permission-operation-invalid",
                    "project.accessProfiles[].permissions.actions[].operations",
                    if action.is_proposal() {
                        "an Action in proposal mode needs exactly the `start` operation here. Grant what a caller may do with the Proposal under `permissions.proposals`"
                    } else {
                        "an Action in immediate mode needs exactly the `invoke` operation here"
                    },
                ));
            }
            let target_locks = compile_permission_targets(
                action,
                entities,
                profile,
                grant,
                target_uses,
                !hook_profiles.contains(profile.id.as_str()),
                errors,
            );
            validate_permission_covers_uses(
                &action.id,
                &profile.id,
                &target_locks,
                target_uses,
                errors,
            );
            let targets = discriminate_permission_targets(&target_locks, target_uses, errors);
            for result in grant.results.iter() {
                if !result_effects.contains(result) {
                    errors.push(Diagnostic::error(
                        "breg.action.permission-result-unknown",
                        "project.accessProfiles[].permissions.actions[].results",
                        "action result permissions must name declared effect identifiers",
                    ));
                }
            }
            grants.push(CompiledActionPermission {
                profile_id: profile.id.clone(),
                acting_for: grant.acting_for.clone(),
                require_access_reason: profile.require_access_reason,
                default: profile.default,
                actor_kind: profile.actor_kind,
                task_grant: profile.task_grant.clone(),
                requester_clients: profile.requester_clients.as_set().clone(),
                principal_claim: Some(profile.principal_claim.clone()),
                required_scopes: profile.required_scopes.as_set().clone(),
                required_purposes: profile.required_purposes.as_set().clone(),
                operations: grant.operations.clone().into_set(),
                targets,
                results: grant.results.clone().into_set(),
            });
        }
    }
    grants.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    grants
}

fn validate_action_permission_sources(
    actions: &BTreeMap<String, CollectedActionSource>,
    profiles: &[ProjectAccessProfileSource],
    errors: &mut Vec<Diagnostic>,
) {
    for profile in profiles {
        for grant in &profile.permissions.actions {
            if !actions.contains_key(&grant.action) {
                errors.push(Diagnostic::error(
                    "breg.action.permission-action-unknown",
                    "project.accessProfiles[].permissions.actions[].action",
                    "an action permission refers to an unknown action",
                ));
            }
        }
    }
}

/// One authored action target grant before it is discriminated by the
/// action's target uses.
struct PermissionTargetLock {
    entity_id: String,
    row_boundaries: Vec<RowBoundarySource>,
    membership_boundaries: Vec<crate::model::CompiledMembershipBoundary>,
}

fn compile_permission_targets(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profile: &ProjectAccessProfileSource,
    grant: &crate::contract::ActionPermissionSource,
    target_uses: &[CompiledActionTargetUse],
    http_reachable: bool,
    errors: &mut Vec<Diagnostic>,
) -> Vec<PermissionTargetLock> {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for target in &grant.targets {
        if !seen.insert(target.entity.as_str()) {
            errors.push(Diagnostic::error(
                "breg.action.permission-target-duplicate",
                "project.accessProfiles[].permissions.actions[].targets[].entity",
                "action target permissions must be unique per Record type",
            ));
        }
        let Some(entity) = entities.get(&target.entity) else {
            errors.push(Diagnostic::error(
                "breg.action.permission-target-unknown",
                "project.accessProfiles[].permissions.actions[].targets[].entity",
                "an action target grant refers to an unknown Record type",
            ));
            continue;
        };
        validate_row_boundaries(
            entity,
            &target.row_boundaries,
            "project.accessProfiles[].permissions.actions[].targets[].rowBoundaries",
            errors,
        );
        validate_permission_access_requirements(
            entity,
            profile,
            &target.row_boundaries,
            "project.accessProfiles[].permissions.actions[].targets",
            errors,
        );
        let writes = target_uses.iter().any(|use_| {
            use_.entity_id == target.entity && crate::membership::is_record_write(use_.operation)
        });
        let membership_boundaries = compile_target_memberships(
            action, entities, profile, entity, &target.row_boundaries, &target.membership_row_boundaries,
            http_reachable,
            true,
            writes,
            &format!("accessProfiles[id={}].permissions.actions[action={}].targets[recordType={}].rowBoundaries", profile.id, grant.action, target.entity),
            errors,
        );
        targets.push(PermissionTargetLock {
            entity_id: target.entity.clone(),
            row_boundaries: target.row_boundaries.clone(),
            membership_boundaries,
        });
    }
    targets.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
    targets
}

#[allow(clippy::too_many_arguments)]
fn compile_target_memberships(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profile: &ProjectAccessProfileSource,
    entity: &CompiledEntity,
    row_boundaries: &[RowBoundarySource],
    entries: &[crate::contract::MembershipRowBoundarySource],
    http_reachable: bool,
    write_grant: bool,
    writes_record: bool,
    location: &str,
    errors: &mut Vec<Diagnostic>,
) -> Vec<crate::model::CompiledMembershipBoundary> {
    let membership_write =
        entity
            .membership
            .as_ref()
            .filter(|_| writes_record)
            .map(|declaration| {
                crate::membership::MembershipWrite::Plan(action, &entity.id, declaration)
            });
    crate::membership::validate_write_admission(
        profile.required_scopes.is_empty(),
        profile.requester_clients.is_empty(),
        http_reachable,
        &profile.principal_claim,
        write_grant,
        membership_write,
        row_boundaries,
        !entries.is_empty(),
        location,
        errors,
    );
    entries
        .iter()
        .filter_map(
            |entry| match crate::membership::resolve_entry(entry, entities, location) {
                Ok((physical, _)) => Some(physical),
                Err(error) => {
                    errors.push(error);
                    None
                }
            },
        )
        .collect()
}

fn discriminate_permission_targets(
    target_locks: &[PermissionTargetLock],
    target_uses: &[CompiledActionTargetUse],
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledActionTargetPermission> {
    let mut targets = Vec::new();
    for target_lock in target_locks {
        let mut matched = false;
        for target_use in target_uses
            .iter()
            .filter(|target_use| target_use.entity_id == target_lock.entity_id)
        {
            matched = true;
            targets.push(CompiledActionTargetPermission {
                entity_id: target_lock.entity_id.clone(),
                operation: target_use.operation,
                source: target_use.source.clone(),
                row_boundaries: target_lock.row_boundaries.clone(),
                membership_boundaries: target_lock.membership_boundaries.clone(),
            });
        }
        if !matched {
            errors.push(Diagnostic::error(
                "breg.action.permission-targets-unused",
                "project.accessProfiles[].permissions.actions[].targets",
                "action permission targets must name a Record type the action creates, patches, or references",
            ));
        }
    }
    targets
}

fn validate_permission_covers_uses(
    action_id: &str,
    profile_id: &str,
    targets: &[PermissionTargetLock],
    target_uses: &[CompiledActionTargetUse],
    errors: &mut Vec<Diagnostic>,
) {
    let missing = target_uses
        .iter()
        .map(|use_| use_.entity_id.as_str())
        .filter(|entity_id| !targets.iter().any(|target| target.entity_id == *entity_id))
        .collect::<BTreeSet<_>>();
    if !missing.is_empty() {
        errors.push(Diagnostic::error(
            "breg.action.permission-targets-incomplete",
            format!("accessProfiles[id={profile_id}].permissions.actions[action={action_id}].targets"),
            &format!(
                "action permissions must cover every created, patched, and referenced Record type; for Action `{action_id}`, the `targets` of access profile `{profile_id}` also need: `{}`",
                missing.into_iter().collect::<Vec<_>>().join("`, `")
            ),
        ));
    }
}

fn validate_row_boundaries(
    entity: &CompiledEntity,
    boundaries: &[RowBoundarySource],
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let mut seen = BTreeSet::new();
    for boundary in boundaries {
        let field_type = crate::authority::compiled_authority_field_type(entity, &boundary.field);
        if field_type
            .as_ref()
            .is_some_and(|field_type| !boundary.valid_operand_for(field_type))
            || !seen.insert(boundary)
        {
            errors.push(Diagnostic::error(
                "breg.action.permission-row-boundary-invalid",
                path,
                "action target row boundaries must be unique and use a nonempty claim or a fixed value of the field's type",
            ));
        }
        if boundary.field == "id" {
            continue;
        }
        let Some(field) = entity.fields.get(&boundary.field) else {
            errors.push(Diagnostic::error(
                "breg.action.permission-row-boundary-field-unknown",
                path,
                "an action target row boundary refers to an unknown field",
            ));
            continue;
        };
        if matches!(
            field.field_type,
            FieldTypeSource::Crs84Point { .. }
                | FieldTypeSource::Crs84Polygon { .. }
                | FieldTypeSource::Structured { .. }
        ) {
            errors.push(Diagnostic::error(
                "breg.action.permission-row-boundary-type-unsupported",
                path,
                "CRS84 point and structured fields cannot be action target row-boundary fields",
            ));
        }
    }
}

fn validate_permission_access_requirements(
    entity: &CompiledEntity,
    profile: &ProjectAccessProfileSource,
    row_boundaries: &[RowBoundarySource],
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    if let Some(requirements) = &entity.access_requirements {
        let grant_profile = AccessProfileSource {
            id: profile.id.clone(),
            acting_for: None,
            display: profile.display(),
            default: profile.default,
            actor_kind: profile.actor_kind,
            requester_clients: profile.requester_clients.clone(),
            task_grant: None,
            principal_claim: profile.principal_claim.clone(),
            required_scopes: profile.required_scopes.clone(),
            required_purposes: profile.required_purposes.clone(),
            require_access_reason: profile.require_access_reason,
            operations: [Operation::Invoke].into(),
            readable_fields: Default::default(),
            readable_fields_ceiling: None,
            readable_attachments: Default::default(),
            writable_fields: Default::default(),
            filterable_fields: Default::default(),
            required_filters: Vec::new(),
            sortable_fields: Default::default(),
            spatial_queries: None,
            row_boundaries: row_boundaries.to_vec(),
            membership_boundaries: Vec::new(),
            require_consent: Vec::new(),
            lookups: Vec::new(),
            read_paths: Vec::new(),
            allow_count: false,
            revision_access: false,
            provenance_fields: Vec::new(),
            allow_data_export: false,
        };
        crate::access::check_profile(requirements, &grant_profile, path, errors);
    }
}

fn compile_action_routes(
    action: &CompiledAction,
    profiles: &[ProjectAccessProfileSource],
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledActionRoute> {
    let route_profiles = action
        .permissions
        .iter()
        .filter_map(|grant| {
            profiles
                .iter()
                .find(|profile| profile.id == grant.profile_id)
                .map(|profile| (grant, profile))
        })
        .collect::<Vec<_>>();
    if route_profiles.is_empty() {
        return Vec::new();
    }
    let default = route_default_profile(
        &route_profiles
            .iter()
            .map(|(_, profile)| *profile)
            .collect::<Vec<_>>(),
        errors,
    );
    let profile_ids = route_profiles
        .iter()
        .map(|(_, profile)| profile.id.clone())
        .collect::<BTreeSet<_>>();
    let mut routes = vec![CompiledActionRoute {
        id: format!(
            "actions.{}.{}",
            action.id,
            if action.execution.is_proposal() {
                "start"
            } else {
                "invoke"
            }
        ),
        action_id: action.id.clone(),
        kind: ActionRouteKind::Invoke,
        method: HttpMethod::Post,
        path: action.route.clone(),
        operation: if action.execution.is_proposal() {
            Operation::Start
        } else {
            Operation::Invoke
        },
        access_profiles: profile_ids.iter().cloned().collect(),
        default_access_profile: default.map(|profile| profile.id.clone()),
    }];
    if let Some(path) = &action.condition_route {
        routes.push(CompiledActionRoute {
            id: format!("actions.{}.target-conditions", action.id),
            action_id: action.id.clone(),
            kind: ActionRouteKind::TargetConditions,
            method: HttpMethod::Post,
            path: path.clone(),
            operation: Operation::Invoke,
            access_profiles: profile_ids.iter().cloned().collect(),
            default_access_profile: default.map(|profile| profile.id.clone()),
        });
    }
    if !action.execution.is_proposal()
        && action
            .inputs
            .iter()
            .any(|input| matches!(input.field_type, FieldTypeSource::Reference { .. }))
    {
        routes.push(CompiledActionRoute {
            id: format!("actions.{}.availability", action.id),
            action_id: action.id.clone(),
            kind: ActionRouteKind::Availability,
            method: HttpMethod::Post,
            path: format!("{}/availability", action.route),
            operation: Operation::Invoke,
            access_profiles: profile_ids.iter().cloned().collect(),
            default_access_profile: default.map(|profile| profile.id.clone()),
        });
    }
    routes
}

/// Proposal grant selection takes the first default grant that holds the
/// operation, so two default profiles may not share an operation on one action.
fn validate_single_default_proposal_grants(
    action_id: &str,
    permissions: &[CompiledProposalPermission],
    errors: &mut Vec<Diagnostic>,
) {
    let mut claimed: BTreeMap<ProposalOperation, &str> = BTreeMap::new();
    for grant in permissions.iter().filter(|grant| grant.default) {
        for operation in &grant.operations {
            match claimed.get(operation) {
                Some(first) if *first != grant.profile_id => {
                    errors.push(Diagnostic::error(
                        "breg.proposal.default-multiple",
                        format!("accessProfiles[id={}].default", grant.profile_id),
                        &format!(
                            "operation `{}` on proposal action `{action_id}` accepts one default profile and `{first}` already claims it; clear `default: true` on `{}` or give the profiles disjoint operations",
                            operation.as_str(),
                            grant.profile_id
                        ),
                    ));
                }
                Some(_) => {}
                None => {
                    claimed.insert(*operation, grant.profile_id.as_str());
                }
            }
        }
    }
}

fn route_default_profile<'a>(
    profiles: &[&'a ProjectAccessProfileSource],
    errors: &mut Vec<Diagnostic>,
) -> Option<&'a ProjectAccessProfileSource> {
    if profiles.len() == 1 {
        return Some(profiles[0]);
    }
    let defaults = profiles
        .iter()
        .copied()
        .filter(|profile| profile.default)
        .collect::<Vec<_>>();
    if defaults.len() > 1 {
        errors.push(Diagnostic::error(
            "breg.action.route-access-default-multiple",
            "project.accessProfiles[].default",
            "an action route accepts at most one default profile; clear default on the other profiles",
        ));
    }
    defaults.first().copied()
}

fn validate_field_type_bounds(
    field_type: &FieldTypeSource,
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    match field_type {
        FieldTypeSource::String {
            min_length,
            max_length,
        } if *max_length == 0 || *max_length > 1_000_000 || min_length > max_length => {
            errors.push(Diagnostic::error(
                "breg.action.input-string-bounds-invalid",
                path,
                "string length bounds are invalid",
            ))
        }
        FieldTypeSource::Text { max_length } if *max_length == 0 || *max_length > 10_000_000 => {
            errors.push(Diagnostic::error(
                "breg.action.input-text-bound-invalid",
                path,
                "text length bound must be positive",
            ));
        }
        FieldTypeSource::VocabularyCode { values, .. }
            if values.is_empty()
                || has_duplicates(values)
                || values.iter().any(|value| !valid_code(value)) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-vocabulary-values-invalid",
                path,
                "a vocabulary input requires a non-empty duplicate-free value set",
            ));
        }
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } if !crate::contract::valid_decimal_bounds(
            *precision,
            *scale,
            minimum.as_deref(),
            maximum.as_deref(),
        ) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-decimal-bounds-invalid",
                path,
                DECIMAL_BOUNDS_REQUIREMENTS,
            ));
        }
        FieldTypeSource::Reference { target, .. } if target.is_empty() => {
            errors.push(Diagnostic::error(
                "breg.action.input-reference-target-invalid",
                path,
                "a reference input must name a target Record type",
            ));
        }
        FieldTypeSource::Crs84Point { precision, bbox }
            if *precision > 9
                || bbox.as_ref().is_some_and(|bbox| {
                    crate::contract::parsed_bbox(bbox, *precision).is_none()
                }) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-crs84-point-bounds-invalid",
                path,
                "CRS84 point precision or CRS84 bounding box is invalid",
            ));
        }
        FieldTypeSource::Crs84Polygon {
            precision,
            bbox,
            max_positions,
        } if *precision > 9
            || !(crate::contract::MIN_CRS84_POLYGON_POSITIONS
                ..=crate::contract::MAX_CRS84_POLYGON_POSITIONS)
                .contains(max_positions)
            || bbox
                .as_ref()
                .is_some_and(|bbox| crate::contract::parsed_bbox(bbox, *precision).is_none()) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-crs84-polygon-bounds-invalid",
                path,
                "CRS84 polygon precision, bounding box, or maximumPositions is invalid",
            ));
        }
        FieldTypeSource::Structured { max_bytes, schema }
            if *max_bytes == 0
                || *max_bytes > crate::contract::MAX_STRUCTURED_VALUE_BYTES
                || !crate::contract::valid_structured_schema(schema) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-structured-schema-invalid",
                path,
                "structured input schema or byte bound is invalid",
            ));
        }
        FieldTypeSource::Structured { schema, .. }
            if jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(schema)
                .is_ok_and(|compiled| compiled.is_valid(&serde_json::Value::Null)) =>
        {
            errors.push(Diagnostic::error(
                "breg.action.input-structured-nullable",
                path,
                "a structured input schema must not accept null; remove null from the schema and leave the input optional, and use `clear` to empty a field",
            ));
        }
        _ => {}
    }
}

fn maximum_field_json_bytes(field_type: &FieldTypeSource) -> Option<u64> {
    match field_type {
        FieldTypeSource::Boolean => Some(5),
        FieldTypeSource::String { max_length, .. } | FieldTypeSource::Text { max_length } => {
            2_u64.checked_add(u64::from(*max_length).checked_mul(6)?)
        }
        FieldTypeSource::Int64 => Some(20),
        FieldTypeSource::Decimal {
            precision, scale, ..
        } => Some(
            2_u64
                .checked_add(u64::from(*precision))?
                .checked_add((*scale > 0) as u64)?
                .checked_add(1)?,
        ),
        FieldTypeSource::Date => Some(12),
        FieldTypeSource::Timestamp => Some(37),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => Some(38),
        FieldTypeSource::VocabularyCode { values, .. } => values
            .iter()
            .map(|value| 2_u64.checked_add(value.len() as u64))
            .max()
            .unwrap_or(Some(2)),
        FieldTypeSource::Crs84Point { .. } => Some(96),
        FieldTypeSource::Crs84Polygon { max_positions, .. } => {
            Some(crate::contract::maximum_polygon_json_bytes(*max_positions))
        }
        FieldTypeSource::Structured { max_bytes, .. } => Some(u64::from(*max_bytes)),
    }
}

pub(crate) fn compatible_field_types(source: &FieldTypeSource, target: &FieldTypeSource) -> bool {
    if source == target {
        return true;
    }
    match (source, target) {
        (
            FieldTypeSource::VocabularyCode {
                vocabulary: source_vocabulary,
                values: source_values,
            },
            FieldTypeSource::VocabularyCode {
                vocabulary: target_vocabulary,
                values: target_values,
            },
        ) => {
            source_vocabulary == target_vocabulary
                && source_values
                    .iter()
                    .all(|value| target_values.contains(value))
        }
        _ => false,
    }
}

pub(crate) fn effective_action_effect_id(effect: &ActionEffectSource, index: usize) -> String {
    effect
        .id
        .clone()
        .unwrap_or_else(|| format!("effect-{}", index + 1))
}

fn write_target_binding_key(target: &CompiledPlanTarget, effect_id: &str) -> String {
    match &target.binding {
        CompiledPlanTargetBinding::Create => format!("create:{}:{}", target.entity_id, effect_id),
        CompiledPlanTargetBinding::Existing { input } => {
            format!("existing:{}:{}", target.entity_id, input)
        }
    }
}

fn validate_id(value: &str, path: &str, errors: &mut Vec<Diagnostic>) {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        });
    if !valid {
        errors.push(Diagnostic::error(
            "breg.identifier.invalid",
            path,
            "an identifier must use the closed lowercase identifier grammar",
        ));
    }
}

fn has_duplicates(values: &[String]) -> bool {
    let mut seen = BTreeSet::new();
    values.iter().any(|value| !seen.insert(value))
}

fn valid_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn party_label(party: Option<crate::contract::ProposalParty>) -> &'static str {
    match party {
        Some(crate::contract::ProposalParty::Owner) => "`party: owner`",
        Some(crate::contract::ProposalParty::Subject) => "`party: subject`",
        None => "an entry without `party`",
    }
}

/// The operations a subject entry may hold. The subject follows work someone
/// else filed: it reads, answers, adds files and withdraws, and never changes
/// what was filed.
const SUBJECT_OPERATIONS: [crate::contract::ProposalOperation; 7] = [
    crate::contract::ProposalOperation::Get,
    crate::contract::ProposalOperation::List,
    crate::contract::ProposalOperation::GetReviewStatus,
    crate::contract::ProposalOperation::Answer,
    crate::contract::ProposalOperation::Add,
    crate::contract::ProposalOperation::Message,
    crate::contract::ProposalOperation::Cancel,
];

fn validate_proposal_subject(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    subject: &crate::contract::ProposalSubjectSource,
    errors: &mut Vec<Diagnostic>,
) {
    let path = format!("actions[id={}].execution.proposal.subject", action.id);
    let Some(input) = action.inputs.iter().find(|input| input.id == subject.input) else {
        errors.push(Diagnostic::error(
            "breg.proposal.subject-input-unknown",
            format!("{path}.input"),
            &format!(
                "the subject input `{}` is not an input of Action `{}`",
                subject.input, action.id
            ),
        ));
        return;
    };
    if !input.required {
        errors.push(Diagnostic::error(
            "breg.proposal.subject-input-optional",
            format!("{path}.input"),
            &format!(
                "the subject input `{}` must be required, so every submitted Proposal names its subject",
                input.id
            ),
        ));
    }
    match (&subject.field, &input.field_type) {
        (
            None,
            FieldTypeSource::String { .. } | FieldTypeSource::Text { .. } | FieldTypeSource::Uuid,
        ) => {}
        (Some(field), FieldTypeSource::Reference { target, .. }) => {
            let plaintext = entities
                .get(target)
                .and_then(|entity| entity.fields.get(field))
                .is_some_and(|declared| {
                    declared.encryption.is_none()
                        && matches!(
                            declared.field_type,
                            FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
                        )
                });
            if !plaintext {
                errors.push(Diagnostic::error(
                    "breg.proposal.subject-field-type",
                    format!("{path}.field"),
                    &format!(
                        "the subject field `{field}` must be a plaintext string or text field of Record type `{target}`"
                    ),
                ));
            }
        }
        (None, _) => errors.push(Diagnostic::error(
            "breg.proposal.subject-input-type",
            format!("{path}.input"),
            &format!(
                "the subject input `{}` must be a string, text or uuid input; to read the subject from a referenced Record, add `field`",
                input.id
            ),
        )),
        (Some(_), _) => errors.push(Diagnostic::error(
            "breg.proposal.subject-input-type",
            format!("{path}.input"),
            &format!(
                "a subject `field` is read through a reference input, and `{}` is not one",
                input.id
            ),
        )),
    }
}

fn validate_party_grant(
    action: &ActionSource,
    profile: &ProjectAccessProfileSource,
    grant: &crate::contract::ProposalPermissionSource,
    subject_declared: bool,
    errors: &mut Vec<Diagnostic>,
) {
    use crate::contract::{ProposalOperation, ProposalParty};
    let path = format!(
        "accessProfiles[id={}].permissions.proposals[action={}]",
        profile.id, action.id
    );
    if grant.submits_for.is_some()
        && (!grant.operations.contains(&ProposalOperation::Submit) || !subject_declared)
    {
        errors.push(Diagnostic::error(
            "breg.proposal.submits-for-invalid",
            format!("{path}.submitsFor"),
            &format!(
                "`submitsFor` lets a Submit name someone else as the subject: it needs `submit` in the same entry and `execution.proposal.subject` on Action `{}`",
                action.id
            ),
        ));
    }
    if grant.party != Some(ProposalParty::Subject) {
        return;
    }
    if !subject_declared {
        errors.push(Diagnostic::error(
            "breg.proposal.subject-undeclared",
            format!("{path}.party"),
            &format!(
                "access profile `{}` holds a `party: subject` entry, but Action `{}` declares no `execution.proposal.subject`",
                profile.id, action.id
            ),
        ));
    }
    let forbidden = grant
        .operations
        .iter()
        .filter(|operation| !SUBJECT_OPERATIONS.contains(operation))
        .map(|operation| operation.as_str())
        .collect::<Vec<_>>();
    if !forbidden.is_empty() {
        errors.push(Diagnostic::error(
            "breg.proposal.subject-operation-forbidden",
            format!("{path}.operations"),
            &format!(
                "a `party: subject` entry cannot hold {}. The subject may hold only get, list, get-review-status, answer, add, message and cancel",
                forbidden.join(", ")
            ),
        ));
    }
    if !matches!(
        profile.actor_kind,
        None | Some(crate::contract::ActorKindSource::Human)
    ) {
        errors.push(Diagnostic::error(
            "breg.proposal.permission-invalid",
            format!("{path}.party"),
            &format!(
                "a `party: subject` entry is for people: access profile `{}` must set `actorKind: human` or leave it unset",
                profile.id
            ),
        ));
    }
    if profile.required_scopes.is_empty()
        && profile.requester_clients.is_empty()
        && profile.principal_claim != "sub"
    {
        errors.push(Diagnostic::error(
            "breg.access.open-subject-principal-not-sub",
            format!("accessProfiles[id={}].principalClaim", profile.id),
            "An open profile with a `party: subject` entry must set principalClaim to sub.",
        ));
    }
}

/// Admission is closed over all possible writers. Never infer a human filing
/// from the observer's rights or a subject value proposed by a caller.
fn owner_binding_allowed(
    action: &ActionSource,
    profiles: &[ProjectAccessProfileSource],
    permissions: &[crate::model::CompiledProposalPermission],
    reader: &crate::model::CompiledProposalPermission,
    binding: &crate::contract::ProposalOwnerVerificationSource,
    subject: Option<&crate::contract::ProposalSubjectSource>,
) -> bool {
    use crate::contract::{ActionPlanSource, ActorKindSource, ProposalOperation, ProposalParty};
    let Some(crate::contract::ProposalSubjectSource {
        input,
        field: Some(field),
    }) = subject
    else {
        return false;
    };
    let Some(FieldTypeSource::Reference { target, .. }) = action
        .inputs
        .iter()
        .find(|f| f.id == *input && f.required)
        .map(|f| &f.field_type)
    else {
        return false;
    };
    let claim = binding.principal_claim.as_str();
    let mut submitters = permissions
        .iter()
        .filter(|p| p.operations.contains(&ProposalOperation::Submit))
        .peekable();
    binding.issuer.is_https()
        && reader.actor_kind == Some(ActorKindSource::Service)
        && reader.party.is_none()
        && reader.acting_for.is_none()
        && reader.task_grant.is_none()
        && reader.operations.len() == 1
        && reader.operations.contains(&ProposalOperation::Get)
        && reader.readable_inputs.contains(input)
        && matches!(&action.plan,ActionPlanSource::Fixed{effects} if effects.iter().any(|e|
            e.operation == Operation::Patch && e.target.from_field.as_ref() == Some(input)))
        && profiles.iter().any(|p| {
            p.id == reader.profile_id
                && p.permissions.entities.iter().any(|r| {
                    r.entity == *target
                        && r.operations.contains(&Operation::Get)
                        && r.acting_for.is_none()
                        && r.readable_fields.contains(field)
                        && r.require_consent.is_empty()
                        && r.membership_row_boundaries.is_empty()
                        && reader.targets.iter().any(|a| {
                            a.entity_id == *target
                                && a.row_boundaries == r.row_boundaries
                                && a.membership_boundaries.is_empty()
                        })
                })
        })
        && submitters.peek().is_some()
        && submitters.all(|p| {
            p.party == Some(ProposalParty::Owner)
                && p.actor_kind == Some(ActorKindSource::Human)
                && p.acting_for.is_none()
                && p.task_grant.is_none()
                && !p.submits_for_anyone
                && p.principal_claim.as_deref() == Some(claim)
        })
        && profiles.iter().all(|p| {
            p.permissions
                .actions
                .iter()
                .filter(|a| a.action == action.id && a.operations.contains(&Operation::Start))
                .all(|a| {
                    p.actor_kind == Some(ActorKindSource::Human)
                        && p.principal_claim == claim
                        && a.acting_for.is_none()
                        && p.task_grant.is_none()
                })
        })
}

fn compile_execution(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
    authorities: &[crate::contract::ReviewAuthoritySource],
    target_uses: &[CompiledActionTargetUse],
    hook_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) -> crate::model::CompiledActionExecution {
    use crate::contract::*;
    use crate::model::*;
    let ActionExecutionSource::Proposal { proposal } = &action.execution else {
        return CompiledActionExecution::Immediate;
    };
    let additional_forms = compile_additional_forms(&action.id, proposal, entities, errors);
    let attachment_field_names = action
        .inputs
        .iter()
        .flat_map(|input| [input.id.clone(), default_api_name(&input.id)])
        .chain([
            "proposalId".to_owned(),
            "actionId".to_owned(),
            "actionRevision".to_owned(),
            "submissionVersion".to_owned(),
            "revision".to_owned(),
            "status".to_owned(),
        ])
        .collect();
    crate::compiler::attachments::validate_slots(
        &proposal.attachments,
        &attachment_field_names,
        &format!("actions[id={}].execution.proposal.attachments", action.id),
        errors,
    );
    crate::compiler::attachments::validate_slot_rules(
        &proposal.attachments,
        &action.inputs,
        &format!("actions[id={}].execution.proposal.attachments", action.id),
        errors,
    );
    let attachments = crate::compiler::attachments::compile_slots(&proposal.attachments);
    if let Some(slot) = &proposal.additions {
        if matches!(proposal.review, ProposalReviewSource::None {}) {
            errors.push(Diagnostic::error(
                "breg.addition.review-required",
                format!("actions[id={}].execution.proposal.additions", action.id),
                "an additions slot requires review.type: required; configure required review or remove additions",
            ));
        }
        crate::compiler::attachments::validate_additions(
            slot,
            &proposal.attachments,
            &attachment_field_names,
            &format!("actions[id={}].execution.proposal.additions", action.id),
            errors,
        );
    }
    let review = match &proposal.review {
        ProposalReviewSource::None {} => CompiledProposalReview::None,
        ProposalReviewSource::Required {
            authority,
            source,
            policy,
        } => {
            if !authorities.iter().any(|entry| {
                &entry.id == authority
                    && entry.protocol == "id.registrystack.org/protocols/review/v1"
            }) {
                errors.push(Diagnostic::error("breg.proposal.review-authority-unknown","actions[].execution.proposal.review.authority","required review must name a declared authority implementing the review protocol"));
            }
            let selection = registry_review_protocol::PolicySelection {
                id: policy.id.clone(),
                version: policy.version.clone(),
                digest: policy.digest.as_ref().map(|digest| {
                    registry_review_protocol::ContentDigest::parse(digest.as_str())
                        .expect("reader checked SHA-256 digest")
                }),
            };
            if selection.check().is_err()
                || source.is_empty()
                || source.len() > 256
                || source.chars().any(char::is_control)
            {
                errors.push(Diagnostic::error("breg.proposal.review-binding-invalid", "actions[].execution.proposal.review", "review source and policy identifier must satisfy the review protocol bounds; omit both version and digest to select the current policy, or supply both for an exact pin"));
            }
            CompiledProposalReview::Required {
                authority: authority.clone(),
                source: source.clone(),
                policy: selection,
            }
        }
    };
    let application = match &proposal.application {
        ProposalApplicationSource::Manual {} => CompiledProposalApplication::Manual,
        ProposalApplicationSource::Automatic { maximum_attempts } => {
            if !(1..=32).contains(maximum_attempts) {
                errors.push(Diagnostic::error(
                    "breg.proposal.application-invalid",
                    "actions[].execution.proposal.application",
                    "automatic application supports 1 through 32 built-in worker attempts",
                ));
            }
            CompiledProposalApplication::Automatic {
                maximum_attempts: *maximum_attempts,
            }
        }
    };
    let subject = proposal.subject.as_ref().map(|subject| {
        validate_proposal_subject(action, entities, subject, errors);
        subject.clone()
    });
    let submit_guards = proposal.submit_guards.as_ref().map(|guards| {
        let path = format!("actions[id={}].execution.proposal.submitGuards.identity", action.id);
        if guards.identity.is_empty()
            || guards.identity.len() > MAXIMUM_SUBMIT_IDENTITY_GUARDS
        {
            errors.push(Diagnostic::error(
                "breg.proposal.submit-guards-bounds",
                &path,
                &format!(
                    "identity Submit guards require 1 through {MAXIMUM_SUBMIT_IDENTITY_GUARDS} entries; remove the empty `submitGuards` block or reduce the list"
                ),
            ));
        }
        if subject.as_ref().is_none_or(|subject| subject.field.is_some()) {
            errors.push(Diagnostic::error(
                "breg.proposal.submit-guard-subject-invalid",
                format!("actions[id={}].execution.proposal.subject", action.id),
                "an identity Submit guard requires a direct subject input; add `subject: {input: <required string input>}` without `field`, or remove the guard",
            ));
        }
        let mut seen = BTreeSet::new();
        let identity = guards
            .identity
            .iter()
            .map(|guard| {
                if !seen.insert(guard.id.as_str()) {
                    errors.push(Diagnostic::error(
                        "breg.proposal.submit-guard-duplicate",
                        &path,
                        &format!(
                            "identity Submit guard `{}` is declared more than once; keep one declaration for each guard id",
                            guard.id
                        ),
                    ));
                }
                if guard.label.trim().is_empty()
                    || guard.label.len() > MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES
                {
                    errors.push(Diagnostic::error(
                        "breg.proposal.submit-guard-label-invalid",
                        format!("{path}[id={}].label", guard.id),
                        &format!(
                            "a Submit guard label must be nonblank and at most {MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES} UTF-8 bytes"
                        ),
                    ));
                }
                CompiledIdentitySubmitGuard {
                    id: guard.id.clone(),
                    label: guard.label.clone(),
                }
            })
            .collect();
        CompiledSubmitGuards { identity }
    });
    let messages = proposal.messages.as_ref().map(|messages| {
        if !(1..=MAX_PROPOSAL_MESSAGE_COUNT).contains(&messages.maximum_count) {
            errors.push(Diagnostic::error(
                "breg.proposal.message-count-invalid",
                format!(
                    "actions[id={}].execution.proposal.messages.maximumCount",
                    action.id
                ),
                &format!("a Proposal thread holds 1 through {MAX_PROPOSAL_MESSAGE_COUNT} messages"),
            ));
        }
        CompiledProposalMessages {
            maximum_count: messages.maximum_count,
        }
    });
    let mut permissions = Vec::new();
    for profile in profiles {
        for grant in profile
            .permissions
            .proposals
            .iter()
            .filter(|grant| grant.action == action.id)
        {
            crate::consent::validate_proposal_permission(profile, grant, entities, errors);
            validate_party_grant(action, profile, grant, subject.is_some(), errors);
            if grant.operations.contains(&ProposalOperation::Message)
                && (messages.is_none()
                    || matches!(
                        profile.actor_kind,
                        Some(ActorKindSource::Agent | ActorKindSource::Service)
                    ))
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.message-grant-invalid",
                    format!(
                        "accessProfiles[id={}].permissions.proposals[action={}].operations",
                        profile.id, action.id
                    ),
                    &format!(
                        "`message` reads and writes the thread between people: Action `{}` must declare `execution.proposal.messages`, and access profile `{}` must set `actorKind: human` or leave it unset",
                        action.id, profile.id
                    ),
                ));
            }
            if application.is_automatic()
                && grant.operations.iter().any(|operation| {
                    matches!(
                        operation,
                        ProposalOperation::Apply | ProposalOperation::Retry
                    )
                })
                && matches!(
                    profile.actor_kind,
                    Some(ActorKindSource::Agent | ActorKindSource::Service)
                )
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.automatic-recovery-requires-human",
                    format!("accessProfiles[id={}].permissions.proposals[action={}].operations", profile.id, action.id),
                    "external Apply or Retry on automatic work is human recovery; service and agent profiles cannot hold those grants",
                ));
            }
            let authority_status = grant.review_authority.is_some();
            if authority_status {
                let matches_authority = matches!(&review, CompiledProposalReview::Required { authority, .. }
                    if Some(authority) == grant.review_authority.as_ref());
                if !matches_authority
                    || profile.actor_kind != Some(ActorKindSource::Service)
                    || grant.operations.len() != 1
                    || !grant
                        .operations
                        .contains(&ProposalOperation::GetReviewStatus)
                    || grant.party.is_some()
                    || grant.submits_for.is_some()
                    || !grant.attests.is_empty()
                    || !grant.targets.is_empty()
                    || !grant.readable_context_fields.is_empty()
                    || !grant.readable_inputs.is_empty()
                    || !grant.readable_attachments.is_empty()
                    || !grant.writable_attachments.is_empty()
                    || grant.writable_inputs.is_some()
                    || grant.readable_review_progress
                {
                    errors.push(Diagnostic::error(
                        "breg.proposal.review-status-authority-invalid",
                        "accessProfiles[].permissions.proposals[].reviewAuthority",
                        "a named review authority requires a service-only GetReviewStatus grant with no Record targets or projected fields",
                    ));
                }
            }
            if grant.readable_review_progress
                && (!matches!(review, CompiledProposalReview::Required { .. })
                    || authority_status
                    || !grant
                        .operations
                        .contains(&ProposalOperation::GetReviewStatus)
                    || grant.party.is_none())
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.review-progress-grant-invalid",
                    "accessProfiles[].permissions.proposals[].readableReviewProgress",
                    "review progress requires party-bound GetReviewStatus authority for an Action with required review, and cannot be enabled on the named review-authority service grant",
                ));
            }

            if profile.actor_kind == Some(ActorKindSource::Agent)
                && profile.task_grant.is_none()
                && (grant.operations.iter().any(|operation| {
                    !matches!(
                        operation,
                        ProposalOperation::Edit | ProposalOperation::GetReviewContext
                    )
                }) || (grant.operations.contains(&ProposalOperation::Edit)
                    && grant.party != Some(ProposalParty::Owner)))
            {
                errors.push(Diagnostic::error("breg.proposal.standing-agent-operation-forbidden", "accessProfiles[].permissions.proposals", "an agent without a task grant can only start or edit caller-owned draft Proposals and read an explicitly bounded review context; other operations require task-grant or human authority"));
            }
            if grant.operations.is_empty() {
                errors.push(Diagnostic::error(
                    "breg.proposal.permission-invalid",
                    "accessProfiles[].permissions.proposals",
                    "Proposal grants require operations and one entry per Action",
                ));
            }
            let declared_guards = submit_guards
                .as_ref()
                .map(|guards| {
                    guards
                        .identity
                        .iter()
                        .map(|guard| guard.id.as_str())
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default();
            let attested_guards = grant
                .attests
                .iter()
                .map(|attestation| attestation.guard.as_str())
                .collect::<BTreeSet<_>>();
            let attestation_path = format!(
                "accessProfiles[id={}].permissions.proposals[action={}].attests",
                profile.id, action.id
            );
            if grant.attests.len() > MAXIMUM_SUBMIT_IDENTITY_GUARDS {
                errors.push(Diagnostic::error(
                    "breg.proposal.attestation-bounds",
                    &attestation_path,
                    &format!(
                        "a Proposal grant may attest at most {MAXIMUM_SUBMIT_IDENTITY_GUARDS} identity guards"
                    ),
                ));
            }
            if attested_guards.len() != grant.attests.len() {
                errors.push(Diagnostic::error(
                    "breg.proposal.attestation-duplicate",
                    &attestation_path,
                    "a Proposal grant may attest each guard once; remove the duplicate guard reference",
                ));
            }
            for attestation in &grant.attests {
                if !valid_source_label(&attestation.source_label) {
                    errors.push(Diagnostic::error(
                        "breg.proposal.attestation-label-invalid",
                        format!(
                            "{attestation_path}[guard={}].sourceLabel",
                            attestation.guard
                        ),
                        &format!(
                            "an attestation source label must be nonblank and at most {MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES} UTF-8 bytes"
                        ),
                    ));
                }
            }
            if !attested_guards.is_subset(&declared_guards) {
                errors.push(Diagnostic::error(
                    "breg.proposal.attestation-guard-unknown",
                    &attestation_path,
                    "every attestation must name an identity guard declared by this Action's `submitGuards`; correct the guard reference or declare it on the Action",
                ));
            }
            if !grant.attests.is_empty()
                && (!grant.operations.contains(&ProposalOperation::Submit)
                    || !matches!(
                        profile.actor_kind,
                        Some(ActorKindSource::Human | ActorKindSource::Service)
                    )
                    || profile.task_grant.is_some()
                    || (profile.required_scopes.is_empty() && profile.requester_clients.is_empty()))
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.attestation-grant-invalid",
                    &attestation_path,
                    "`attests` requires `submit`, an explicit human or service actor, no task grant, and a profile constrained by `requiredScopes` or `requesterClients`",
                ));
            }
            if grant.operations.contains(&ProposalOperation::Submit)
                && !declared_guards.is_empty()
                && attested_guards != declared_guards
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.submit-attestation-missing",
                    &attestation_path,
                    "a grant that holds `submit` on a guarded Action must attest every declared identity guard; add the missing `attests` entries or remove `submit`",
                ));
            }
            // One entry per party; an entry bound to no party governs the
            // whole Action for its profile, so it stands alone.
            if permissions
                .iter()
                .any(|entry: &CompiledProposalPermission| {
                    entry.profile_id == profile.id
                        && (entry.party == grant.party
                            || entry.party.is_none()
                            || grant.party.is_none())
                })
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.permission-invalid",
                    format!(
                        "accessProfiles[id={}].permissions.proposals[action={}]",
                        profile.id, action.id
                    ),
                    &format!(
                        "access profile `{}` holds more than one Proposal entry for Action `{}` where the second is {}. Hold at most one entry for each party (`party: owner`, `party: subject`), and no entry without `party` beside them",
                        profile.id,
                        action.id,
                        party_label(grant.party),
                    ),
                ));
            }
            if grant
                .operations
                .contains(&ProposalOperation::GetApplicationActor)
                && !grant.operations.contains(&ProposalOperation::Get)
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.application-actor-grant-invalid",
                    "accessProfiles[].permissions.proposals[].operations",
                    "get-application-actor is a supplemental disclosure grant and requires get in the same Proposal grant",
                ));
            }
            let mut targets = Vec::new();
            let mut seen = BTreeSet::new();
            for target in &grant.targets {
                if !seen.insert(&target.record_type) {
                    errors.push(Diagnostic::error(
                        "breg.proposal.permission-target-duplicate",
                        "accessProfiles[].permissions.proposals[].targets",
                        "target grants must be unique",
                    ));
                }
                let Some(entity) = entities.get(&target.record_type) else {
                    errors.push(Diagnostic::error(
                        "breg.proposal.permission-target-unknown",
                        "accessProfiles[].permissions.proposals[].targets",
                        "target grant must name a declared Record type",
                    ));
                    continue;
                };
                validate_row_boundaries(
                    entity,
                    &target.row_boundaries,
                    "accessProfiles[].permissions.proposals[].targets[].rowBoundaries",
                    errors,
                );
                validate_permission_access_requirements(
                    entity,
                    profile,
                    &target.row_boundaries,
                    "accessProfiles[].permissions.proposals[].targets",
                    errors,
                );
                let write_grant = grant
                    .operations
                    .iter()
                    .copied()
                    .any(crate::membership::is_proposal_write);
                let writes = write_grant
                    && target_uses.iter().any(|use_| {
                        use_.entity_id == target.record_type
                            && crate::membership::is_record_write(use_.operation)
                    });
                let membership_boundaries = compile_target_memberships(
                    action, entities, profile, entity, &target.row_boundaries, &target.membership_row_boundaries,
                    !hook_profiles.contains(profile.id.as_str()),
                    write_grant,
                    writes,
                    &format!("accessProfiles[id={}].permissions.proposals[action={}].targets[recordType={}].rowBoundaries", profile.id, grant.action, target.record_type),
                    errors,
                );
                targets.push(CompiledProposalTargetPermission {
                    entity_id: target.record_type.clone(),
                    row_boundaries: target.row_boundaries.clone(),
                    membership_boundaries,
                });
            }
            if !authority_status
                && target_uses
                    .iter()
                    .any(|use_| !seen.contains(&use_.entity_id))
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.permission-targets-incomplete",
                    "accessProfiles[].permissions.proposals[].targets",
                    "Proposal authority must cover every planned and referenced target type",
                ));
            }
            let context_fields = proposal
                .review_context
                .as_ref()
                .map(|context| context.fields.keys().cloned().collect::<BTreeSet<_>>())
                .unwrap_or_default();
            if !grant.readable_context_fields.is_subset(&context_fields) {
                errors.push(Diagnostic::error(
                    "breg.proposal.context-field-unknown",
                    "accessProfiles[].permissions.proposals[].readableContextFields",
                    "context grants must name fields in this Action's declared review context",
                ));
            }
            // Form values reach only a person reading for themselves; a
            // profile no such person reads through may not hold a form field.
            let form_fields = proposal
                .review_context
                .as_ref()
                .map(|context| {
                    context
                        .fields
                        .iter()
                        .filter(|(_, source)| {
                            matches!(
                                source,
                                crate::contract::ProposalContextValueSource::AdditionalForm { .. }
                            )
                        })
                        .map(|(name, _)| name.clone())
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default();
            if (profile.task_grant.is_some()
                || matches!(
                    profile.actor_kind,
                    Some(ActorKindSource::Agent | ActorKindSource::Service)
                ))
                && !grant.readable_context_fields.is_disjoint(&form_fields)
            {
                errors.push(Diagnostic::error(
                    "breg.additional-form.context-reader-invalid",
                    format!(
                        "accessProfiles[id={}].permissions.proposals[action={}].readableContextFields",
                        profile.id, action.id
                    ),
                    &format!(
                        "a review-context field that shows an additional form is served only to a person reading for themselves: access profile `{}` is an agent, service or task-grant profile and may not read it",
                        profile.id
                    ),
                ));
            }
            if grant
                .operations
                .contains(&ProposalOperation::GetTaskGrantContext)
                && (profile.actor_kind != Some(ActorKindSource::Service)
                    || grant.readable_context_fields.is_empty()
                    || proposal.review_context.is_none())
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.task-context-grant-invalid",
                    "accessProfiles[].permissions.proposals[]",
                    "get-task-grant-context requires a service profile and a non-empty subset of the Action's declared review-context fields",
                ));
            }
            let input_ids = action
                .inputs
                .iter()
                .map(|input| input.id.clone())
                .collect::<BTreeSet<_>>();
            if !grant.readable_inputs.is_subset(&input_ids)
                || (!grant.readable_inputs.is_empty()
                    && !grant.operations.contains(&ProposalOperation::Get))
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.input-grant-invalid",
                    "accessProfiles[].permissions.proposals[].readableInputs",
                    "input disclosure grants must name declared Action inputs and require Get",
                ));
            }
            let writes_inputs = grant.operations.iter().any(|operation| {
                matches!(
                    operation,
                    ProposalOperation::Edit | ProposalOperation::Revise | ProposalOperation::Rebase
                )
            });
            // A standing agent cannot hold Get, so it drafts blind and replaces the whole input
            // as authored. The rule below protects clients that merge into what they read.
            let standing_agent =
                profile.actor_kind == Some(ActorKindSource::Agent) && profile.task_grant.is_none();
            if writes_inputs && !standing_agent {
                // Edit, Revise, and Rebase replace the stored input wholesale. A client
                // merges its change into what it read, so an input it may write but not
                // read would be cleared, or would fail when required.
                let written = grant
                    .writable_inputs
                    .as_ref()
                    .map_or(&input_ids, |writable| writable.as_set());
                let unreadable = written
                    .iter()
                    .filter(|id| input_ids.contains(*id) && !grant.readable_inputs.contains(*id))
                    .cloned()
                    .collect::<Vec<_>>();
                if !unreadable.is_empty() {
                    // Narrowing writableInputs cannot help: the fixed-input rule below
                    // requires every input outside it to be readable too.
                    errors.push(Diagnostic::error(
                        "breg.proposal.input-write-unreadable",
                        format!(
                            "accessProfiles[id={}].permissions.proposals[action={}].readableInputs",
                            profile.id, action.id
                        ),
                        &format!(
                            "access profile `{}` may write input(s) {} of Action `{}` through edit, revise, or rebase but cannot read them, so a client would clear or lose them. Next: add {} to readableInputs (with get)",
                            profile.id,
                            unreadable.join(", "),
                            action.id,
                            unreadable.join(", "),
                        ),
                    ));
                }
            }
            if let Some(writable) = &grant.writable_inputs {
                let starts = profile.permissions.actions.iter().any(|permission| {
                    permission.action == action.id
                        && permission.operations.contains(&Operation::Start)
                });
                // An edit must restate every fixed input unchanged, so a fixed input the
                // grant cannot read would turn the equality refusal into a value oracle.
                // Readable inputs already require Get.
                let fixed_inputs_readable = !writes_inputs
                    || input_ids
                        .iter()
                        .filter(|id| !writable.contains(*id))
                        .all(|id| grant.readable_inputs.contains(id));
                if !writable.is_subset(&input_ids)
                    || !(writes_inputs || starts)
                    || !fixed_inputs_readable
                {
                    errors.push(Diagnostic::error(
                        "breg.proposal.input-grant-invalid",
                        "accessProfiles[].permissions.proposals[].writableInputs",
                        "input write grants must name declared Action inputs, accompany Start, Edit, Revise, or Rebase authority, and leave every other input readable when Edit, Revise, or Rebase is granted",
                    ));
                }
            }
            let attachment_ids = attachments
                .keys()
                .cloned()
                .chain(proposal.additions.iter().map(|slot| slot.id.clone()))
                .collect::<BTreeSet<_>>();
            if !grant.readable_attachments.is_subset(&attachment_ids)
                || !grant.writable_attachments.is_subset(&attachment_ids)
                || (!grant.readable_attachments.is_empty()
                    && !grant.operations.contains(&ProposalOperation::Get))
                || grant.writable_attachments.iter().any(|id| {
                    let operation = if proposal
                        .additions
                        .as_ref()
                        .is_some_and(|slot| &slot.id == id)
                    {
                        ProposalOperation::Add
                    } else {
                        ProposalOperation::Edit
                    };
                    !grant.operations.contains(&operation)
                })
            {
                errors.push(Diagnostic::error(
                    "breg.proposal.attachment-grant-invalid",
                    "accessProfiles[].permissions.proposals",
                    "attachment grants must name declared slots and require Get for reads, Edit for attachment writes, or Add for additions",
                ));
            }
            if grant
                .readable_forms
                .iter()
                .any(|id| !additional_forms.contains_key(id))
                || grant
                    .writable_forms
                    .iter()
                    .any(|id| !additional_forms.contains_key(id))
                || (!grant.readable_forms.is_empty()
                    && !grant.operations.contains(&ProposalOperation::Get))
                || (!grant.writable_forms.is_empty()
                    && !grant.operations.contains(&ProposalOperation::Add))
            {
                errors.push(Diagnostic::error(
                    "breg.additional-form.grant-invalid",
                    "accessProfiles[].permissions.proposals",
                    "form grants must name declared forms and require Get for reads or Add for writes",
                ));
            }
            permissions.push(CompiledProposalPermission {
                profile_id: profile.id.clone(),
                verify_owner: grant.verify_owner.clone(),
                acting_for: grant.acting_for.clone(),
                review_authority: grant.review_authority.clone(),
                readable_review_progress: grant.readable_review_progress,
                require_access_reason: profile.require_access_reason,
                default: profile.default,
                actor_kind: profile.actor_kind,
                task_grant: profile.task_grant.clone(),
                requester_clients: profile.requester_clients.as_set().clone(),
                principal_claim: Some(profile.principal_claim.clone()),
                required_scopes: profile.required_scopes.as_set().clone(),
                required_purposes: profile.required_purposes.as_set().clone(),
                operations: grant.operations.as_set().clone(),
                party: grant.party,
                submits_for_anyone: grant.submits_for == Some(ProposalSubmitsFor::Anyone),
                attests: grant
                    .attests
                    .iter()
                    .map(|attestation| CompiledProposalAttestation {
                        guard: attestation.guard.clone(),
                        source_label: attestation.source_label.clone(),
                    })
                    .collect(),
                targets,
                readable_context_fields: grant.readable_context_fields.as_set().clone(),
                readable_inputs: grant.readable_inputs.as_set().clone(),
                readable_attachments: grant.readable_attachments.as_set().clone(),
                writable_attachments: grant.writable_attachments.as_set().clone(),
                readable_forms: grant.readable_forms.as_set().clone(),
                writable_forms: grant.writable_forms.as_set().clone(),
                writable_inputs: grant
                    .writable_inputs
                    .as_ref()
                    .map(|inputs| inputs.as_set().clone()),
            });
        }
    }
    validate_single_default_proposal_grants(&action.id, &permissions, errors);
    for reader in &permissions {
        if let Some(binding) = &reader.verify_owner {
            if !owner_binding_allowed(
                action,
                profiles,
                &permissions,
                reader,
                binding,
                subject.as_ref(),
            ) {
                errors.push(Diagnostic::error("breg.proposal.owner-binding-invalid",
                    format!("accessProfiles[id={}].permissions.proposals[action={}].verifyOwner",reader.profile_id,action.id),
                    "Verify owner requires a direct service Get of the readable subject reference and its field, only human owners submitting for themselves under the named principal claim, and a fixed patch of the referenced Record."));
            }
        }
    }
    if let Some(context) = &proposal.review_context {
        validate_id(
            &context.id,
            "actions[].execution.proposal.reviewContext.id",
            errors,
        );
        if context.fields.len() > 64 {
            errors.push(Diagnostic::error(
                "breg.proposal.context-bounds",
                "actions[].execution.proposal.reviewContext",
                "review context supports at most 64 fields",
            ));
        }
        for (name, value) in &context.fields {
            if !valid_api_name(name) || reserved_logical_name(name) {
                errors.push(Diagnostic::error(
                    "breg.proposal.context-name-invalid",
                    format!("actions[id={}].execution.proposal.reviewContext.fields.{name}", action.id),
                    &format!("Action `{}` names the review-context field `{name}`, which is not an API name; write it in camelCase with letters and digits only, such as `fullName`, and not as a name every Record has: `id`, `recordId`, `revision`, `createdAt`, `updatedAt` or `deletedAt`", action.id),
                ));
            }
            use crate::contract::ProposalContextValueSource;
            let valid = match value {
                ProposalContextValueSource::AdditionalForm { form } => {
                    if !additional_forms.contains_key(form) {
                        errors.push(Diagnostic::error(
                            "breg.additional-form.context-unknown",
                            "actions[].execution.proposal.reviewContext.fields",
                            "the review-context field must name a declared form",
                        ));
                    }
                    true
                }
                ProposalContextValueSource::Document { slot } => attachments.contains_key(slot),
                ProposalContextValueSource::Additions { slot } => proposal
                    .additions
                    .as_ref()
                    .is_some_and(|declared| &declared.id == slot),
                ProposalContextValueSource::Input { input } => {
                    action.inputs.iter().any(|field| &field.id == input)
                }
                ProposalContextValueSource::Record { input, field } => action
                    .inputs
                    .iter()
                    .find(|entry| &entry.id == input)
                    .is_some_and(|entry| match &entry.field_type {
                        FieldTypeSource::Reference { target, .. } => entities
                            .get(target)
                            .and_then(|entity| entity.fields.get(field))
                            .is_some_and(|field| field.encryption.is_none()),
                        _ => false,
                    }),
                ProposalContextValueSource::Changes {
                    record_type,
                    fields,
                } => {
                    !fields.is_empty()
                        && fields.len() <= 64
                        && fields.iter().collect::<BTreeSet<_>>().len() == fields.len()
                        && entities.get(record_type).is_some_and(|entity| {
                            fields.iter().all(|field| {
                                entity
                                    .fields
                                    .get(field)
                                    .is_some_and(|field| field.encryption.is_none())
                            })
                        })
                }
            };
            if !valid {
                errors.push(Diagnostic::error(
                    "breg.proposal.context-mapping-invalid",
                    "actions[].execution.proposal.reviewContext.fields",
                    "context must select a declared document slot, an input, an unencrypted referenced Record field, or 1–64 distinct unencrypted fields from frozen Record changes",
                ));
            }
        }
    }
    CompiledActionExecution::Proposal {
        proposal: CompiledProposalPolicy {
            hooks: Vec::new(),
            system_apply_grant: None,
            review,
            application,
            allocate_identifiers: proposal.allocate_identifiers,
            retention: match proposal.retention.mode {
                ProposalRetentionMode::Retain => CompiledProposalRetentionMode::Retain,
                ProposalRetentionMode::OperatorErase => {
                    CompiledProposalRetentionMode::OperatorErase
                }
            },
            review_context: proposal.review_context.clone(),
            attachments,
            additions: proposal.additions.clone(),
            additional_forms,
            promotions: Vec::new(),
            permissions,
            subject,
            submit_guards,
            messages,
        },
    }
}

/// Identity used by migration classification, independent of presentation,
/// grant order, and the target-row snapshot revision. Grants are keyed by
/// profile id (one per profile per action), so their order carries no meaning.
/// Record schema changes are classified by their own migration rules; frozen
/// Proposals keep the stricter snapshot fence.
#[must_use]
pub fn migration_review_revision(action: &CompiledAction) -> String {
    let mut action = action.clone();
    action
        .permissions
        .sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
    action.definition_revision.clear();
    action.display = Default::default();
    action.grouping = None;
    for input in &mut action.inputs {
        input.display = Default::default();
    }
    if let Some(handler) = &mut action.handler {
        for label in handler.refusals.values_mut() {
            label.clear();
        }
    }
    for guard in &mut action.requires {
        guard.label = None;
    }
    if let crate::model::CompiledActionExecution::Proposal { proposal } = &mut action.execution {
        // Form declarations may change without reinterpreting a frozen Action.
        proposal.additional_forms.clear();
        proposal
            .permissions
            .sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
        for permission in &mut proposal.permissions {
            for attestation in &mut permission.attests {
                attestation.source_label.clear();
            }
        }
        for hook in &mut proposal.hooks {
            hook.display = Default::default();
        }
        for slot in proposal.attachments.values_mut() {
            slot.label = None;
            slot.description = None;
            slot.document_types.sort_by(|a, b| a.id.cmp(&b.id));
            for document_type in &mut slot.document_types {
                document_type.label.clear();
            }
        }
        if let Some(guards) = &mut proposal.submit_guards {
            for guard in &mut guards.identity {
                guard.label.clear();
            }
        }
        // The thread changes no frozen work: requests in flight get it at
        // activation.
        proposal.messages = None;
        if let Some(grant) = &mut proposal.system_apply_grant {
            grant.revision.clear();
            grant.action_revision.clear();
        }
    }
    let value = serde_json::to_value(action).expect("compiled Action serializes");
    format!(
        "sha256:{}",
        hex_lower(&Sha256::digest(
            canonicalize_json(&value).expect("compiled Action canonicalizes")
        ))
    )
}

pub(crate) fn finalize_action_revisions(
    inventory: &mut CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
) {
    for action in &mut inventory.actions {
        action.definition_revision = definition_revision(action, entities);
        let grant = system_grant_for_action(action, entities);
        if let crate::model::CompiledActionExecution::Proposal { proposal } = &mut action.execution
        {
            if matches!(
                proposal.application,
                crate::model::CompiledProposalApplication::Automatic { .. }
            ) {
                proposal.system_apply_grant = Some(grant);
            }
        }
    }
}

/// Derive the exact product-owned authority ceiling for a compiled Action.
/// The result is inert until a trusted executor binds it to one execution.
pub(crate) fn system_grant_for_action(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> crate::model::CompiledSystemApplyGrant {
    let mut targets =
        BTreeMap::<(String, Operation), crate::model::CompiledSystemApplyTarget>::new();
    for use_ in &action.target_uses {
        let operation = if use_.operation == Operation::Invoke {
            Operation::Get
        } else {
            use_.operation
        };
        let target = targets
            .entry((use_.entity_id.clone(), operation))
            .or_insert_with(|| crate::model::CompiledSystemApplyTarget {
                entity_id: use_.entity_id.clone(),
                operation,
                fields: BTreeSet::new(),
                read_fields: BTreeSet::new(),
            });
        if matches!(operation, Operation::Create | Operation::Patch) {
            target.fields.extend(use_.fields.iter().cloned());
        }
        target.read_fields.extend(use_.fields.iter().cloned());
    }
    for guard in &action.requires {
        let target = targets
            .entry((guard.entity_id.clone(), Operation::Get))
            .or_insert_with(|| crate::model::CompiledSystemApplyTarget {
                entity_id: guard.entity_id.clone(),
                operation: Operation::Get,
                fields: BTreeSet::new(),
                read_fields: BTreeSet::new(),
            });
        target.read_fields.extend(guard.referenced_fields());
    }
    for ((entity_id, operation), target) in &mut targets {
        if *operation == Operation::Create {
            if let Some(entity) = entities.get(entity_id) {
                target
                    .fields
                    .extend(entity.generated_fields().map(|field| field.id.clone()));
            }
        }
    }
    let targets = targets.into_values().collect::<Vec<_>>();
    compiled_system_grant(action, targets)
}

/// Add the exact anchor facts the timer executor must read under lock even
/// when the invoked Action only creates records.
pub(crate) fn system_grant_for_timer_action(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    anchor: &str,
    anchor_read_fields: &BTreeSet<String>,
) -> crate::model::CompiledSystemApplyGrant {
    let mut grant = system_grant_for_action(action, entities);
    if let Some(target) = grant
        .targets
        .iter_mut()
        .find(|target| target.entity_id == anchor && target.operation == Operation::Get)
    {
        target
            .read_fields
            .extend(anchor_read_fields.iter().cloned());
    } else {
        grant.targets.push(crate::model::CompiledSystemApplyTarget {
            entity_id: anchor.to_owned(),
            operation: Operation::Get,
            fields: BTreeSet::new(),
            read_fields: anchor_read_fields.clone(),
        });
    }
    grant.targets.sort_by(|left, right| {
        (&left.entity_id, left.operation).cmp(&(&right.entity_id, right.operation))
    });
    compiled_system_grant(action, grant.targets)
}

/// Apply the ordinary Action ceilings to the exact timer anchor work added
/// after Action compilation. Existing input/effect bindings retain their
/// ordinary multiplicity; one exact anchor and each locked field count once.
pub(crate) fn validate_timer_plan_bounds(
    path: &str,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    anchor: &str,
    anchor_inputs: &BTreeSet<String>,
    anchor_read_fields: &BTreeSet<String>,
    errors: &mut Vec<Diagnostic>,
) {
    let anchor_already_targeted = action.target_uses.iter().any(|use_| {
        use_.entity_id == anchor
            && matches!(
                &use_.source,
                CompiledActionTargetUseSource::Input { input }
                    if anchor_inputs.contains(input)
            )
    });
    let target_count = plan_target_count(&action.target_uses)
        .saturating_add(usize::from(!anchor_already_targeted));
    if target_count > usize::from(MAX_PLAN_TARGETS) {
        errors.push(Diagnostic::error(
            "breg.timer.bounds-targets",
            path,
            "the Action targets plus the exact timer anchor exceed the supported target-record ceiling",
        ));
    }

    let Some(mut snapshot_bytes) =
        maximum_snapshot_bytes(&action.inputs, entities, &action.effects)
    else {
        errors.push(Diagnostic::error(
            "breg.timer.bounds-snapshot-unknown",
            path,
            "the timer anchor contains a field whose locked snapshot size cannot be bounded",
        ));
        return;
    };
    let already_budgeted_before = action
        .effects
        .iter()
        .filter(|effect| {
            effect.target.entity_id == anchor
                && effect.operation == Operation::Patch
                && matches!(
                    &effect.target.binding,
                    CompiledPlanTargetBinding::Existing { input }
                        if anchor_inputs.contains(input)
                )
        })
        .flat_map(|effect| {
            effect.mutations.iter().map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, .. } | CompiledPlanMutation::Clear { field } => {
                    field.clone()
                }
            })
        })
        .collect::<BTreeSet<_>>();
    let Some(anchor_entity) = entities.get(anchor) else {
        return;
    };
    for field in anchor_read_fields.difference(&already_budgeted_before) {
        let Some(compiled_field) = anchor_entity.fields.get(field) else {
            continue;
        };
        let Some(maximum) = maximum_field_json_bytes(&compiled_field.field_type) else {
            errors.push(Diagnostic::error(
                "breg.timer.bounds-snapshot-unknown",
                path,
                "the timer anchor contains a field whose locked snapshot size cannot be bounded",
            ));
            return;
        };
        let Some(next) = snapshot_bytes
            .checked_add(field.len() as u64 + 8)
            .and_then(|bytes| bytes.checked_add(maximum.max(4)))
        else {
            errors.push(Diagnostic::error(
                "breg.timer.bounds-snapshot-bytes",
                path,
                "the Action snapshot plus exact timer anchor reads exceed the supported snapshot-size ceiling",
            ));
            return;
        };
        snapshot_bytes = next;
    }
    if snapshot_bytes > u64::from(MAX_PLAN_SNAPSHOT_BYTES) {
        errors.push(Diagnostic::error(
            "breg.timer.bounds-snapshot-bytes",
            path,
            "the Action snapshot plus exact timer anchor reads exceed the supported snapshot-size ceiling",
        ));
    }
}

fn compiled_system_grant(
    action: &CompiledAction,
    targets: Vec<crate::model::CompiledSystemApplyTarget>,
) -> crate::model::CompiledSystemApplyGrant {
    let payload =
        json!({"actionId":action.id,"actionRevision":action.definition_revision,"targets":targets});
    let revision = format!(
        "sha256:{}",
        hex_lower(&Sha256::digest(
            canonicalize_json(&payload).expect("normalized system grant canonicalizes")
        ))
    );
    crate::model::CompiledSystemApplyGrant {
        revision,
        action_id: action.id.clone(),
        action_revision: action.definition_revision.clone(),
        targets,
    }
}

/// The slots as part of the Action's identity. Labels and descriptions are
/// presentation copy, so new wording is not a new Action. A slot without
/// conditions or document types hashes as it did before they existed.
fn attachment_slot_contracts(
    slots: &BTreeMap<String, crate::model::CompiledAttachmentSlot>,
) -> BTreeMap<&str, serde_json::Value> {
    slots
        .iter()
        .map(|(id, slot)| {
            let mut contract = json!({
                "id":slot.id,"required":slot.required,"maximumBytes":slot.maximum_bytes,
                "contentTypes":slot.content_types,"classification":slot.classification,
            });
            for (kind, expr) in slot.rules() {
                let key = if kind == "required-when" {
                    "requiredWhen"
                } else {
                    "allowedWhen"
                };
                contract[key] = crate::predicate::site::canonical_predicate_value(expr);
            }
            if !slot.document_types.is_empty() {
                contract["documentTypes"] = json!(slot
                    .document_types
                    .iter()
                    .map(|document_type| document_type.id.as_str())
                    .collect::<BTreeSet<_>>());
            }
            (id.as_str(), contract)
        })
        .collect()
}

pub(crate) fn definition_revision(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> String {
    let mut used = BTreeMap::<String, BTreeSet<String>>::new();
    for use_ in &action.target_uses {
        used.entry(use_.entity_id.clone())
            .or_default()
            .extend(use_.fields.iter().cloned());
    }
    for guard in &action.requires {
        used.entry(guard.entity_id.clone())
            .or_default()
            .extend(guard.referenced_fields());
    }
    let targets=used.into_iter().filter_map(|(id,mut fields)| {
        let target=entities.get(&id)?;
        // Both write operations freeze and validate complete before/after rows,
        // so requiredness and retained-field bounds belong to their closure.
        if action.effects.iter().any(|effect|effect.target.entity_id==id && matches!(effect.operation,Operation::Create|Operation::Patch)) {fields.extend(target.fields.keys().cloned());}
        let fields=fields.into_iter().filter_map(|id|target.fields.get(&id).map(|field|{
            let mut contract=json!({"type":field.field_type,"required":field.required,"classification":field.classification,"pattern":field.pattern,"encrypted":field.encryption});
            if let Some(generate)=&field.generate {
                contract["generate"]=json!(generate);
            }
            if let Some(required_when)=&field.required_when {
                contract["requiredWhen"]=crate::predicate::site::canonical_predicate_value(required_when);
            }
            if let Some(allowed_when)=&field.allowed_when {
                contract["allowedWhen"]=crate::predicate::site::canonical_predicate_value(allowed_when);
            }
            (id,contract)
        })).collect::<BTreeMap<_,_>>();
        Some((id,json!({"fields":fields,"constraints":target.constraints,"mutationMode":target.mutation_mode,"changeControl":target.change_control})))
    }).collect::<BTreeMap<_,_>>();
    let policy = match &action.execution {
        crate::model::CompiledActionExecution::Immediate => {
            let mut policy = json!({"mode":"immediate"});
            if !action.concurrency.is_condition_required() {
                policy["concurrency"] = json!(action.concurrency);
            }
            policy
        }
        crate::model::CompiledActionExecution::Proposal { proposal } => {
            let mut policy = json!({"mode":"proposal","review":proposal.review,"application":proposal.application,"retention":proposal.retention,"reviewContext":proposal.review_context,"attachments":attachment_slot_contracts(&proposal.attachments)});
            // The target closure already binds every create's generator and scope.
            // Keep the original revision for Submit, including explicit Submit.
            if !proposal.allocate_identifiers.is_submit() {
                policy["allocateIdentifiers"] = json!(proposal.allocate_identifiers);
            }
            if let Some(slot) = &proposal.additions {
                policy["additions"] = json!(slot);
            }
            // The subject decides who may follow frozen work, so declaring
            // or moving it changes the Action. Omitted when undeclared.
            if let Some(subject) = &proposal.subject {
                policy["subject"] = json!(subject);
            }
            // An attestation is valid only for a filing admitted under the
            // same issuer and claim rules. Do not let a new observer attest
            // older service-owned submissions. Adding another observer for
            // an existing rule leaves that rule and frozen work unchanged.
            let verification: BTreeSet<_> = proposal
                .permissions
                .iter()
                .filter_map(|permission| permission.verify_owner.as_ref())
                .map(|rule| (rule.issuer.as_str(), rule.principal_claim.as_str()))
                .collect();
            if !verification.is_empty() {
                policy["ownerVerification"] = json!(verification);
            }
            // Submit guards change which grants may freeze work. Omission
            // preserves every unguarded Action's pre-feature revision. Guard
            // labels are presentation copy, so only the ids are hashed.
            if let Some(submit_guards) = &proposal.submit_guards {
                let identity = submit_guards
                    .identity
                    .iter()
                    .map(|guard| json!({"id":guard.id}))
                    .collect::<Vec<_>>();
                policy["submitGuards"] = json!({"identity":identity});
            }
            // Promotions change what an approved Proposal writes, so they are
            // part of the Action's identity. Omitting an empty list keeps the
            // revision of every Action without promotions unchanged.
            if !proposal.promotions.is_empty() {
                policy["promotions"] = json!(proposal.promotions);
            }
            policy
        }
    };
    let inputs = action
        .inputs
        .iter()
        .map(|input| {
            let mut contract = json!({
                "id":input.id,"apiName":input.api_name,"fieldType":input.field_type,
                "required":input.required,"classification":input.classification,
            });
            // A pattern decides which values Submit accepts. Omission keeps
            // the revision of every Action without one unchanged.
            if let Some(pattern) = &input.pattern {
                contract["pattern"] = json!(pattern);
            }
            if let Some(required_when) = &input.required_when {
                contract["requiredWhen"] =
                    crate::predicate::site::canonical_predicate_value(required_when);
            }
            if let Some(allowed_when) = &input.allowed_when {
                contract["allowedWhen"] =
                    crate::predicate::site::canonical_predicate_value(allowed_when);
            }
            if let Some(derived_required_when) = &input.derived_required_when {
                contract["derivedRequiredWhen"] =
                    crate::predicate::site::canonical_predicate_value(derived_required_when);
            }
            if let Some(derived_allowed_when) = &input.derived_allowed_when {
                contract["derivedAllowedWhen"] =
                    crate::predicate::site::canonical_predicate_value(derived_allowed_when);
            }
            contract
        })
        .collect::<Vec<_>>();
    let function = action.handler.as_ref().map(|function| {
        let mut value = serde_json::to_value(function).expect("compiled function serializes");
        value["refusals"] = json!(function.refusals.keys().collect::<Vec<_>>());
        value
    });
    // Guard labels are presentation copy, so rewording one leaves the Action's
    // identity, and every Proposal frozen against it, unchanged.
    let requires = crate::model::without_labels(&action.requires);
    let mut payload = json!({"id":action.id,"apiName":action.api_name,"inputs":inputs,"plan":{"effects":action.effects,"function":function},"commitGuards":{"targets":requires,"evidence":action.commit_evidence},"planEvidence":action.evidence,"targets":targets,"execution":policy,"consentIssuer":action.consent_issuer});
    if let Some(approval) = &action.approval {
        payload["commitGuards"]["approval"] = json!(approval);
    }
    // Request-file bindings decide which request part fills which record
    // slot, so they are part of the Action's identity. Omitting an empty map
    // keeps the revision of every Action without request files unchanged.
    if !action.attachments.is_empty() {
        payload["attachments"] = json!(action.attachments);
    }
    format!(
        "sha256:{}",
        hex_lower(&Sha256::digest(
            canonicalize_json(&payload).expect("normalized Action canonicalizes")
        ))
    )
}

#[cfg(test)]
mod membership_target_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::{parse_project_json, MembershipRowBoundarySource};
    use serde_json::json;

    fn project() -> (crate::contract::RegistryProject, crate::CompiledRegistry) {
        let mut source = crate::proposal_hooks::test_model::source(json!([]));
        let fixture = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        for id in ["membership", "organization"] {
            source["recordTypes"][id] = fixture["recordTypes"][id].clone();
            source["recordTypes"][id]["primaryDataset"] = json!("directory");
        }
        source["recordTypes"]["membership"]["accessRequirements"]["requiredScopes"] =
            json!(["proposal:manage"]);
        source["recordTypes"]["membership"]["membership"]["profiles"] = json!(["clerk"]);
        source["recordTypes"]["target"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"organization","type":"reference","target":"organization","classification":"internal"}));
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        (project, registry)
    }

    fn entry() -> MembershipRowBoundarySource {
        MembershipRowBoundarySource {
            field: "organization".into(),
            membership: "membership".into(),
            within: None,
            fields: Vec::new(),
            invalid_anchor: false,
        }
    }

    #[test]
    fn an_action_target_membership_entry_reaches_every_discriminated_use() {
        let (mut project, registry) = project();
        let profile = &mut project.access_profiles[0];
        profile.permissions.actions[0].targets[0].membership_row_boundaries = vec![entry()];
        let uses = &registry.actions().actions[0].target_uses;
        let mut errors = Vec::new();
        let locks = compile_permission_targets(
            &project.actions[0],
            registry.entities(),
            profile,
            &profile.permissions.actions[0],
            uses,
            true,
            &mut errors,
        );
        let targets = discriminate_permission_targets(&locks, uses, &mut errors);
        assert!(targets.len() > 1);
        assert!(targets.iter().all(|target| {
            target.membership_boundaries.len() == 1
                && target.membership_boundaries[0].membership_entity == "membership"
        }));
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn a_proposal_target_membership_entry_reaches_the_compiled_target() {
        let (mut project, registry) = project();
        let action = &registry.actions().actions[0];
        project.access_profiles[0].permissions.proposals[0].targets[0].membership_row_boundaries =
            vec![entry()];
        let mut errors = Vec::new();
        let execution = compile_execution(
            &project.actions[0],
            registry.entities(),
            &project.access_profiles,
            &project.review_authorities,
            &action.target_uses,
            &BTreeSet::new(),
            &mut errors,
        );
        let crate::model::CompiledActionExecution::Proposal { proposal } = execution else {
            panic!("expected a Proposal");
        };
        let compiled = &proposal.permissions[0].targets[0].membership_boundaries;
        assert_eq!(compiled.len(), 1);
        assert_eq!(compiled[0].membership_entity, "membership");
        assert!(errors.is_empty(), "{errors:?}");
    }
}
