// SPDX-License-Identifier: Apache-2.0
//! Governed Review display over frozen inputs/changes and current disclosure.
use super::*;
use crate::api::proposals::ProposalRecordReadAuthority;
use crate::contract::ProposalContextValueSource;
use crate::proposal_workflow::ProposalSnapshot;

/// The Records whose current member values a read released, by Record type.
pub(super) type ReleasedRecords = BTreeMap<String, BTreeSet<Uuid>>;

/// The projected fields and the Records whose current row they read.
pub(super) async fn fields(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    registry: &CompiledRegistry,
    document: &ProposalDocument,
    authority: &ProposalAuthority,
    records: &BTreeMap<String, ProposalRecordReadAuthority>,
    frozen: &ProposalSnapshot,
    selected_fields: Option<&BTreeSet<String>>,
) -> Result<(Map<String, Value>, ReleasedRecords), MutationError> {
    let action = proposal_action(registry, &document.action_id)?;
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::PreconditionFailed);
    };
    let mapping = proposal
        .review_context
        .as_ref()
        .ok_or(MutationError::PreconditionFailed)?;
    let permission = proposal
        .permissions
        .iter()
        .find(|permission| {
            permission.profile_id == authority.common.access_profile()
                && permission.party == authority.party
                && permission.operations.contains(&match authority.operation {
                    ProposalAuthorityOperation::Lifecycle(operation) => operation,
                    ProposalAuthorityOperation::Start => return false,
                })
        })
        .ok_or(MutationError::PreconditionFailed)?;
    let fields = mapping
        .fields
        .iter()
        .filter(|(field, _)| selected_fields.is_none_or(|selected| selected.contains(*field)));
    if fields
        .clone()
        .any(|(field, _)| !permission.readable_context_fields.contains(field))
    {
        return Err(MutationError::PreconditionFailed);
    }
    let document_contract = if fields.clone().any(|(_, source)| {
        matches!(
            source,
            ProposalContextValueSource::Document { .. }
                | ProposalContextValueSource::Additions { .. }
        )
    }) {
        Some(
            crate::compiler::review_context::compile_schema(registry, action)
                .map_err(|_| MutationError::Unavailable)?
                .ok_or(MutationError::PreconditionFailed)?,
        )
    } else {
        None
    };
    frozen
        .verify_digest(&crate::proposal_workflow::ProposalKey::new(
            EntityId::new(&document.action_id).map_err(workflow_error)?,
            RecordId::new(document.proposal_id.to_string()).map_err(workflow_error)?,
        ))
        .map_err(workflow_error)?;
    if frozen.version().get() as i64 != document.header.submission_version
        || frozen.contract_fingerprint().as_str() != document.action_revision
    {
        return Err(MutationError::PreconditionFailed);
    }
    let targets = if fields
        .clone()
        .any(|(_, source)| matches!(source, ProposalContextValueSource::Changes { .. }))
    {
        frozen
            .verify_digest(&crate::proposal_workflow::ProposalKey::new(
                EntityId::new(&document.action_id).map_err(workflow_error)?,
                RecordId::new(document.proposal_id.to_string()).map_err(workflow_error)?,
            ))
            .map_err(workflow_error)?;
        let targets = proposal_store::load_targets(
            guarded.transaction(),
            &document.action_id,
            document.proposal_id,
            i64::from(frozen.version().get()),
        )
        .await?;
        proposal_prepare::validate_frozen_targets(registry, action, frozen, &targets)?;
        targets
    } else {
        Vec::new()
    };
    // Resolve the selected Record scopes before acquiring document metadata.
    // Keep the canonical field order independently of acquisition order.
    let record_source = |source: &ProposalContextValueSource| {
        matches!(
            source,
            ProposalContextValueSource::Record { .. } | ProposalContextValueSource::Changes { .. }
        )
    };
    let mut projected = BTreeMap::new();
    let mut released = ReleasedRecords::new();
    for (field, source) in fields
        .clone()
        .filter(|(_, source)| record_source(source))
        .chain(fields.filter(|(_, source)| !record_source(source)))
    {
        let resolved = match source {
            ProposalContextValueSource::AdditionalForm { form } => {
                if authority.operation
                    != ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
                    || !authority.receives_form_values
                {
                    return Err(MutationError::PreconditionFailed);
                }
                Value::Array(
                    super::forms::items(
                        guarded.transaction(),
                        document,
                        Some(form),
                        None,
                        &proposal.additional_forms,
                    )
                    .await?
                    .into_iter()
                    .filter(|item| item.get("input").is_some())
                    .collect(),
                )
            }

            ProposalContextValueSource::Additions { slot } => {
                let schema = document_contract
                    .as_ref()
                    .ok_or(MutationError::PreconditionFailed)?;
                let mut items = Vec::new();
                for addition in crate::attachment_store::additions::metadata(
                    guarded.transaction(),
                    &document.action_id,
                    document.proposal_id,
                    i64::from(frozen.version().get()),
                    slot,
                )
                .await?
                {
                    let file = addition.file;
                    if !file.verification_status.permits_content() {
                        continue;
                    }
                    let path = format!("/v1/proposals/{}/additions/{}?submissionVersion={}&reviewContextField={}&effectDigest={}&contextSchemaDigest={}",
                        document.proposal_id, addition.id, frozen.version().get(), field,
                        frozen.effect_digest().as_str().replace(':', "%3A"), schema.digest.replace(':', "%3A"));
                    items.push(json!({"type":"document","slotId":slot,"sha256":file.sha256,
                        "contentType":file.content_type,"byteSize":file.byte_size,
                        "download":{"method":"GET","operation":"get-review-context",
                            "accessProfile":authority.common.access_profile(),"path":path}}));
                }
                json!(items)
            }
            ProposalContextValueSource::Document { slot } => {
                let definition = proposal
                    .attachments
                    .get(slot)
                    .ok_or(MutationError::PreconditionFailed)?;
                if let Some(manifest) = frozen.attachments().get(slot) {
                    crate::attachment_store::require_frozen_reference(
                        guarded.transaction(),
                        &document.action_id,
                        document.proposal_id,
                        document.header.submission_version,
                        slot,
                        manifest,
                    )
                    .await?;
                    let schema = document_contract
                        .as_ref()
                        .ok_or(MutationError::PreconditionFailed)?;
                    let path = format!("/v1/proposals/{}/attachments/{}?submissionVersion={}&reviewContextField={}&effectDigest={}&contextSchemaDigest={}",
                        document.proposal_id, slot, frozen.version().get(), field,
                        frozen.effect_digest().as_str().replace(':', "%3A"), schema.digest.replace(':', "%3A"));
                    json!({"type":"document","slotId":slot,"sha256":manifest.sha256,
                        "contentType":manifest.content_type,"byteSize":manifest.byte_size,
                        "download":{"method":"GET","operation":"get-review-context",
                            "accessProfile":authority.common.access_profile(),"path":path}})
                } else if !definition.required {
                    Value::Null
                } else {
                    return Err(MutationError::PreconditionFailed);
                }
            }
            ProposalContextValueSource::Input { input } => match frozen.inputs().get(input) {
                Some(value) => value.clone(),
                None => absent_input(action, input)?,
            },
            ProposalContextValueSource::Record { input, field } => {
                let declared = action
                    .inputs
                    .iter()
                    .find(|declared| declared.id == *input)
                    .ok_or(MutationError::PreconditionFailed)?;
                let crate::contract::FieldTypeSource::Reference { target, .. } =
                    &declared.field_type
                else {
                    return Err(MutationError::PreconditionFailed);
                };
                let entity = registry
                    .entities()
                    .get(target)
                    .ok_or(MutationError::PreconditionFailed)?;
                let record = records
                    .get(target)
                    .ok_or(MutationError::PreconditionFailed)?;
                require_fields(record, std::slice::from_ref(field))?;
                install_disclosure(guarded.transaction(), record).await?;
                match frozen.inputs().get(input) {
                    // An omitted optional reference names no Record, and the
                    // compiler declares this context field nullable for it.
                    None => absent_input(action, input)?,
                    Some(Value::Null) if !declared.required => Value::Null,
                    Some(reference) => {
                        let id = reference
                            .as_str()
                            .and_then(|id| Uuid::parse_str(id).ok())
                            .ok_or(MutationError::PreconditionFailed)?;
                        guarded
                            .switch_policy_role(
                                crate::generated_ddl::PolicyRoleKind::Record,
                                record.context.access_profile(),
                            )
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        let row =
                            load_proposal_row(guarded.transaction(), entity, id, false).await?;
                        require_snapshot(guarded, entity, record, authority, id, &row.data).await?;
                        guarded
                            .reset_policy_role()
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        released.entry(target.clone()).or_default().insert(id);
                        let optional = !entity
                            .fields
                            .get(field)
                            .ok_or(MutationError::PreconditionFailed)?
                            .required;
                        let withheld = withheld_members(entity, record, &row.data)?;
                        match row.data.get(field) {
                            // A withheld member reads as an unset optional one.
                            Some(_) if withheld.contains(field) => Value::Null,
                            Some(value) => value.clone(),
                            None if optional => Value::Null,
                            None => return Err(MutationError::PreconditionFailed),
                        }
                    }
                }
            }
            ProposalContextValueSource::Changes {
                record_type,
                fields,
            } => {
                let entity = registry
                    .entities()
                    .get(record_type)
                    .ok_or(MutationError::PreconditionFailed)?;
                let record = records
                    .get(record_type)
                    .ok_or(MutationError::PreconditionFailed)?;
                require_fields(record, fields)?;
                install_disclosure(guarded.transaction(), record).await?;
                let mut changes = Vec::new();
                for target in targets
                    .iter()
                    .filter(|target| target.entity_id == *record_type)
                {
                    // The current state decides what the reviewer may see. A
                    // create that is not applied yet has no row, so its
                    // prospective state decides.
                    let mut current = &target.after;
                    let row;
                    // Existing targets also require current ordinary Record
                    // visibility. A moved or erased row cannot disclose its
                    // formerly visible values through a retained Proposal.
                    if target.operation == Operation::Patch || document.header.state == "applied" {
                        guarded
                            .switch_policy_role(
                                crate::generated_ddl::PolicyRoleKind::Record,
                                record.context.access_profile(),
                            )
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        row = load_proposal_row(
                            guarded.transaction(),
                            entity,
                            target.record_id,
                            false,
                        )
                        .await?;
                        require_snapshot(
                            guarded,
                            entity,
                            record,
                            authority,
                            target.record_id,
                            &row.data,
                        )
                        .await?;
                        guarded
                            .reset_policy_role()
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        current = &row.data;
                        released
                            .entry(record_type.clone())
                            .or_default()
                            .insert(target.record_id);
                    }
                    let withheld = withheld_members(entity, record, current)?;
                    // A change set is history: `before` and `after` are past
                    // states, which a history condition on the current state
                    // withholds like any other history surface.
                    if crate::disclosure::plan(entity, record.context.access_profile())
                        .withholds_history(current)
                        .map_err(|_| MutationError::PreconditionFailed)?
                    {
                        return Err(MutationError::PreconditionFailed);
                    }
                    let visible = |snapshot: &Map<String, Value>| {
                        select(
                            snapshot,
                            fields.iter().filter(|field| !withheld.contains(*field)),
                        )
                    };
                    if let Some(before) = &target.before {
                        require_snapshot(
                            guarded,
                            entity,
                            record,
                            authority,
                            target.record_id,
                            before,
                        )
                        .await?;
                    }
                    require_snapshot(
                        guarded,
                        entity,
                        record,
                        authority,
                        target.record_id,
                        &target.after,
                    )
                    .await?;
                    guarded
                        .reset_policy_role()
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                    changes.push(json!({
                        "recordId":target.record_id,"operation":target.operation,
                        "before":target.before.as_ref().map(&visible),
                        "after":visible(&target.after),
                    }));
                }
                Value::Array(changes)
            }
        };
        projected.insert(field.clone(), resolved);
    }
    Ok((projected.into_iter().collect(), released))
}

/// Apply the caller's current Record read rule to every frozen target of the
/// submission, as a Record Get would: row boundaries, membership, consent and
/// disclosure conditions. A target that exists is read as it stands now; a
/// create not applied yet has no row, so its prospective state decides, and
/// only existing Records are released. A submission without frozen targets,
/// or any target the rule refuses, refuses the read whole.
pub(super) async fn target_reads(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    registry: &CompiledRegistry,
    document: &ProposalDocument,
    authority: &ProposalAuthority,
    records: &BTreeMap<String, ProposalRecordReadAuthority>,
) -> Result<ReleasedRecords, MutationError> {
    let workflow = proposal_store::load(
        guarded.transaction(),
        &document.action_id,
        document.proposal_id,
        false,
    )
    .await?;
    let frozen = workflow
        .current_proposal()
        .ok_or(MutationError::PreconditionFailed)?;
    frozen
        .verify_digest(&crate::proposal_workflow::ProposalKey::new(
            EntityId::new(&document.action_id).map_err(workflow_error)?,
            RecordId::new(document.proposal_id.to_string()).map_err(workflow_error)?,
        ))
        .map_err(workflow_error)?;
    if i64::from(frozen.version().get()) != document.header.submission_version {
        return Err(MutationError::PreconditionFailed);
    }
    let targets = proposal_store::load_targets(
        guarded.transaction(),
        &document.action_id,
        document.proposal_id,
        i64::from(frozen.version().get()),
    )
    .await?;
    // Applied targets are read from current rows. Cancelled and rejected
    // submissions may still have a complete prospective row from Submit.
    // Never interpret a missing deferred identifier as a disclosed null
    // under a successor that expects an issued number.
    let complete = matches!(document.header.state.as_str(), "cancelled" | "rejected")
        && targets
            .iter()
            .filter(|target| target.operation == Operation::Create)
            .all(|target| {
                registry
                    .entities()
                    .get(&target.entity_id)
                    .is_some_and(|entity| {
                        entity
                            .generated_fields()
                            .all(|field| target.after.contains_key(&field.id))
                    })
            });
    if document.header.state == "applied" || complete {
        proposal_prepare::validate_target_snapshots(frozen, &targets)?;
    } else {
        proposal_prepare::validate_frozen_targets(
            registry,
            proposal_action(registry, &document.action_id)?,
            frozen,
            &targets,
        )?;
    }
    if targets.is_empty() {
        return Err(MutationError::PreconditionFailed);
    }
    let mut released = ReleasedRecords::new();
    for target in &targets {
        let entity = registry
            .entities()
            .get(&target.entity_id)
            .ok_or(MutationError::PreconditionFailed)?;
        let record = records
            .get(&target.entity_id)
            .ok_or(MutationError::PreconditionFailed)?;
        install_disclosure(guarded.transaction(), record).await?;
        let row;
        let mut current = &target.after;
        if target.operation == Operation::Patch || document.header.state == "applied" {
            guarded
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    record.context.access_profile(),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            row = load_proposal_row(guarded.transaction(), entity, target.record_id, false).await?;
            current = &row.data;
            released
                .entry(target.entity_id.clone())
                .or_default()
                .insert(target.record_id);
        }
        require_snapshot(
            guarded,
            entity,
            record,
            authority,
            target.record_id,
            current,
        )
        .await?;
        guarded
            .reset_policy_role()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        withheld_members(entity, record, current)?;
    }
    Ok(released)
}

/// Prepare refuses a submission that omits a required input, so the frozen
/// inputs omit only optional ones, which the compiler declares nullable. A
/// required input missing here is a retained submission that no longer
/// matches its Action: an integrity failure for the operator, not a refusal
/// the caller caused.
fn absent_input(action: &CompiledAction, input: &str) -> Result<Value, MutationError> {
    match action.inputs.iter().find(|declared| declared.id == input) {
        Some(declared) if !declared.required => Ok(Value::Null),
        Some(_) => Err(MutationError::Unavailable),
        None => Err(MutationError::PreconditionFailed),
    }
}

fn require_fields(
    record: &ProposalRecordReadAuthority,
    fields: &[String],
) -> Result<(), MutationError> {
    if fields.iter().all(|field| record.fields.contains(field)) {
        Ok(())
    } else {
        Err(MutationError::PreconditionFailed)
    }
}

async fn install_disclosure(
    tx: &Transaction<'_>,
    record: &ProposalRecordReadAuthority,
) -> Result<(), MutationError> {
    record
        .context
        .install_row_boundaries(tx)
        .await
        .map_err(|_| MutationError::PreconditionFailed)?;
    let recipients = serde_json::to_string(record.context.recipients())
        .map_err(|_| MutationError::Unavailable)?;
    // The Proposal's target grant admits inspection, but must not become a
    // permissive alternative to ordinary Record membership or consent.
    tx.execute("SELECT set_config('registry.proposal_target_context','',true), set_config('registry.recipients',$1,true)", &[&recipients]).await.map_err(map_database_error)?;
    Ok(())
}

async fn require_snapshot(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    entity: &CompiledEntity,
    record: &ProposalRecordReadAuthority,
    authority: &ProposalAuthority,
    id: Uuid,
    snapshot: &Map<String, Value>,
) -> Result<(), MutationError> {
    if !record
        .context
        .authorizes_record_snapshot(entity, snapshot, id)
        .map_err(|_| MutationError::PreconditionFailed)?
    {
        return Err(MutationError::PreconditionFailed);
    }
    // Reuse the same generated invoker probes as ordinary reads. Prospective
    // creates have no current table row; their selected values still require
    // today's membership and consent for the snapshot's exact subjects.
    let probes = crate::membership::row_probes(entity, record.context.access_profile());
    if !probes.is_empty() {
        guarded
            .switch_policy_role(
                crate::generated_ddl::PolicyRoleKind::Record,
                record.context.access_profile(),
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
    }
    for probe in probes {
        let mut matched = false;
        for field_id in &probe.fields {
            let key = if field_id == "id" {
                id
            } else {
                let Some(value) = snapshot
                    .get(field_id)
                    .and_then(Value::as_str)
                    .and_then(|value| Uuid::parse_str(value).ok())
                else {
                    continue;
                };
                value
            };
            let sql = format!("SELECT {}", probe.sql("$1::uuid"));
            if guarded
                .transaction()
                .query_one(&sql, &[&key])
                .await
                .map_err(map_database_error)?
                .get::<_, Option<bool>>(0)
                == Some(true)
            {
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(MutationError::PreconditionFailed);
        }
    }
    let (kind, profile) = authority.policy_role();
    guarded
        .switch_policy_role(kind, profile)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    require_proposal_target_snapshot(guarded.transaction(), authority, entity, id, snapshot)
        .await?;
    guarded
        .reset_policy_role()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(())
}

/// The members the profile may not see on `state`. A record the profile
/// cannot see at all is refused, as an unauthorized row is.
fn withheld_members(
    entity: &CompiledEntity,
    record: &ProposalRecordReadAuthority,
    state: &Map<String, Value>,
) -> Result<BTreeSet<String>, MutationError> {
    let plan = crate::disclosure::plan(entity, record.context.access_profile());
    // A state that cannot be evaluated fails closed.
    if plan
        .withholds_record(state)
        .map_err(|_| MutationError::PreconditionFailed)?
    {
        return Err(MutationError::PreconditionFailed);
    }
    plan.withheld_fields(state)
        .map(|fields| fields.into_iter().map(str::to_owned).collect())
        .map_err(|_| MutationError::PreconditionFailed)
}

fn select<'a>(
    snapshot: &Map<String, Value>,
    fields: impl Iterator<Item = &'a String>,
) -> Map<String, Value> {
    fields
        .map(|field| {
            (
                field.clone(),
                snapshot.get(field).cloned().unwrap_or(Value::Null),
            )
        })
        .collect()
}
