// SPDX-License-Identifier: Apache-2.0
//! Reconcile under the same advisory lock and exact request binding as execution.
//! The durable spent key survives suppression or expiry of the held reply.
use super::*;
use crate::api::proposals::ProposalReceipt;

fn response(value: &Value) -> Result<HeldResponse, MutationError> {
    Ok(HeldResponse::from_json(
        200,
        value,
        BTreeMap::from([(
            PermittedResponseHeader::ContentType,
            b"application/json".to_vec(),
        )]),
    )?)
}

impl MutationTransaction {
    pub(crate) async fn proposal_receipt(
        &self,
        client: &mut Client,
        registry: &CompiledRegistry,
        input: &ProposalMutationInput<'_>,
        receipt: &ProposalReceipt,
        deadline: tokio::time::Instant,
    ) -> Result<MutationOutcome, MutationError> {
        let action = proposal_action(registry, input.action_id)?;
        validate_recovery_actor(action, input)?;
        if input.authority.is_system()
            || input.claims.and_then(|claims| claims.principal()).is_none()
            || input.proposal_id.is_some() != receipt.prior.is_some()
            || input.executor_lease.is_some()
        {
            return Err(MutationError::PreconditionFailed);
        }
        let mut guarded = self
            .begin_proposal_transaction(client, input.authority)
            .await?;
        guarded
            .set_statement_budget(deadline.saturating_duration_since(tokio::time::Instant::now()))
            .await
            .map_err(|_statement_budget_unavailable| MutationError::Unavailable)?;
        // Use the writer's lock order. Erasure and a concurrent transition cannot
        // change disclosure or the admission revision underneath this read.
        let mut document = if let Some(id) = input.proposal_id {
            let doc = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Share,
            )
            .await?;
            self.authorize_proposal_document_guarded(&mut guarded, registry, &doc, input.authority)
                .await?;
            let (revision, version) = receipt.prior.ok_or(MutationError::InvalidRequest)?;
            if doc.action_id != action.id
                || input.expected_etag
                    != Some(
                        self.proposal_etag_at(
                            &doc,
                            input.authority,
                            &receipt.action_revision,
                            revision,
                            version,
                        )?
                        .as_str(),
                    )
            {
                return Err(MutationError::PreconditionFailed);
            }
            Some(doc)
        } else {
            None
        };
        let binding = self.proposal_binding(registry, input, Some(&receipt.action_revision))?;
        let tx = guarded.transaction();
        let stored = lock_and_load(tx, &binding).await?;
        let link = tx
            .query_opt(
                "SELECT action_id,proposal_id,submission_version,action_revision
            FROM registry_internal.registry_proposal_idempotency_links WHERE key_reference=$1",
                &[&binding.key_reference],
            )
            .await
            .map_err(map_database_error)?;
        let mut disclosure = ProposalReadDisclosure::default();
        let mut count = 0;
        let reply = if let Some(row) = stored
            .as_ref()
            .filter(|row| matches!(row.metadata, StoredResultMetadata::Proposal { .. }))
        {
            let StoredResultMetadata::Proposal {
                record_revision,
                submission_version,
                ref record_reference,
                ..
            } = row.metadata
            else {
                return Err(MutationError::Unavailable);
            };
            let link = link.ok_or(MutationError::Unavailable)?;
            let id = link.get::<_, Uuid>(1);
            let held: Value = serde_json::from_slice(row.response.body())
                .map_err(|_may_quote_stored_receipt| MutationError::Unavailable)?;
            let start = input.operation == ProposalAuthorityOperation::Start;
            if link.get::<_, String>(0) != action.id
                || link.get::<_, i64>(2) != submission_version
                || link.get::<_, String>(3) != receipt.action_revision
                || input.proposal_id.is_some_and(|expected| id != expected)
                || record_reference != &format!("/v1/proposals/{id}")
                || row.response.status() != if start { 201 } else { 200 }
                || held["id"] != json!(id)
                || held["actionId"] != action.id
                || held["revision"] != record_revision
                || held["submissionVersion"] != submission_version
                || !valid_successor(input, receipt, &held, record_revision, submission_version)
            {
                return Err(MutationError::Unavailable);
            }
            if start {
                let doc =
                    proposal_store::load_document(tx, id, proposal_store::DocumentLock::Share)
                        .await?;
                self.authorize_start_inputs(&mut guarded, registry, action, &doc, input.authority)
                    .await?;
                document = Some(doc);
            }
            let doc = document.as_ref().ok_or(MutationError::Unavailable)?;
            if doc.action_id != action.id
                || doc.header.workflow_revision < record_revision
                || doc.header.submission_version < submission_version
            {
                return Err(MutationError::Unavailable);
            }
            if matches!(held["state"].as_str(), Some("submitted" | "applied")) {
                let snapshot=guarded.transaction().query_opt(
                    "SELECT effect_digest,contract_fingerprint FROM registry_internal.registry_proposal_submissions
                    WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL",
                    &[&action.id,&id,&submission_version]).await.map_err(map_database_error)?
                    .ok_or(MutationError::Unavailable)?;
                if held["effectDigest"] != snapshot.get::<_, String>(0)
                    || receipt.action_revision != snapshot.get::<_, String>(1)
                {
                    return Err(MutationError::Unavailable);
                }
            }
            if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
                let workflow =
                    proposal_store::load(guarded.transaction(), &action.id, id, false).await?;
                let application = workflow.application().ok_or(MutationError::Unavailable)?;
                let verified = public_application(application, false);
                if [
                    "applicationId",
                    "effectDigest",
                    "submissionVersion",
                    "resultLinks",
                ]
                .iter()
                .any(|key| held["application"][key] != verified[key])
                {
                    return Err(MutationError::Unavailable);
                }
            }
            disclosure = self
                .replay_proposal_disclosure(&mut guarded, registry, action, doc, input, row)
                .await?;
            count = 1;
            response(&held)?
        } else {
            // The same zero-result spent marker as a closed immediate Action.
            // There is no Proposal row or invented workflow revision for Start.
            let marker = response(&json!({"settlement":"prevented"}))?;
            let metadata = StoredResultMetadata::ImmediateAction { result_count: 0 };
            if link.is_some()
                || stored
                    .as_ref()
                    .is_some_and(|row| row.response != marker || row.metadata != metadata)
            {
                return Err(MutationError::Unavailable);
            }
            if stored.is_some() {
                marker
            } else {
                if let Some(doc) = &document {
                    if receipt.prior
                        != Some((doc.header.workflow_revision, doc.header.submission_version))
                        || doc.action_revision != receipt.action_revision
                    {
                        return Err(MutationError::PreconditionFailed);
                    }
                    replay_party_refusal(doc, &binding)?;
                    if input.operation
                        == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply)
                    {
                        let workflow =
                            proposal_store::load(tx, &action.id, doc.proposal_id, false).await?;
                        verify_apply_binding(
                            input,
                            workflow
                                .current_proposal()
                                .ok_or(MutationError::PreconditionFailed)?,
                        )?;
                        if workflow.application().is_some() {
                            return Err(MutationError::PreconditionFailed);
                        }
                    }
                } else {
                    if receipt.action_revision != action.definition_revision {
                        return Err(MutationError::PreconditionFailed);
                    }
                    let values = validate_proposal_input(
                        action,
                        input.input.as_ref().ok_or(MutationError::InvalidRequest)?,
                    )?;
                    validate_input_write_authority(action, input.authority, &values, None)?;
                    super::super::check_action_input_constraints(tx, action, &values).await?;
                    for (entity_id, id) in input_targets(action, &values)? {
                        let entity = registry
                            .entities()
                            .get(&entity_id)
                            .ok_or(MutationError::InvalidRequest)?;
                        input
                            .authority
                            .install_target(
                                guarded.transaction(),
                                registry,
                                Uuid::nil(),
                                1,
                                ProposalTargetPhase::Preparation,
                                &entity_id,
                                id,
                                Operation::Get,
                                &proposal_read_fields(action, &entity_id),
                                None,
                                None,
                            )
                            .await
                            .map_err(|_concealed_target| MutationError::PreconditionFailed)?;
                        load_admitted_proposal_row(&mut guarded, input.authority, entity, id, true)
                            .await?;
                    }
                }
                if receipt.settle {
                    insert_result(guarded.transaction(), &binding, &metadata, &marker).await?;
                    marker
                } else {
                    response(&json!({"settlement":"absent"}))?
                }
            }
        };
        check_current_proposal_grant(input.authority)?;
        guarded
            .commit()
            .await
            .map_err(|_commit_not_confirmed| MutationError::Unavailable)?;
        self.finish_proposal_read_audit_detail(
            input.authority,
            HttpMethod::Post,
            document.as_ref(),
            count,
            disclosure,
            input.correlation,
        )
        .await?;
        check_current_proposal_grant(input.authority)?;
        Ok(MutationOutcome {
            response: reply,
            replayed: stored.is_some(),
        })
    }
}

/// A saved reply must be the immediate result of the original transition,
/// even if today's authorized resource has moved on since then.
fn valid_successor(
    input: &ProposalMutationInput<'_>,
    receipt: &ProposalReceipt,
    held: &Value,
    revision: i64,
    version: i64,
) -> bool {
    use ProposalOperation as Op;
    let Some(action) = held["actionRevision"].as_str() else {
        return false;
    };
    let Some((prior, prior_version)) = receipt.prior else {
        return input.operation == ProposalAuthorityOperation::Start
            && revision == 1
            && version == 1
            && action == receipt.action_revision
            && held["state"] == "draft";
    };
    let ProposalAuthorityOperation::Lifecycle(operation) = input.operation else {
        return false;
    };
    if prior.checked_add(1) != Some(revision)
        || (operation != Op::Rebase
            && action != receipt.action_revision
            && held["submittedActionRevision"] != receipt.action_revision)
    {
        return false;
    }
    let same = prior_version == version;
    let next = prior_version.checked_add(1) == Some(version);
    match operation {
        Op::Submit | Op::Retry | Op::Add | Op::Answer => same && held["state"] == "submitted",
        Op::Message => same && matches!(held["state"].as_str(), Some("draft" | "submitted")),
        Op::Edit => same && held["state"] == "draft",
        Op::Revise => next && held["state"] == "draft",
        Op::Rebase => (same || next) && held["state"] == "draft",
        Op::Cancel => same && held["state"] == "cancelled",
        Op::Apply => {
            same && held["state"] == "applied"
                && input.submission_version.map(i64::from) == Some(version)
                && held["effectDigest"].as_str() == input.effect_digest
        }
        _ => false,
    }
}
