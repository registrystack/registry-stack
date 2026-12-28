// SPDX-License-Identifier: Apache-2.0
//! A caller's minimal observation of a single retained submission. Only
//! current, actionable manual applications can require a second, fresh read.
use super::*;
use crate::api::VerifiedRequestClaims;
use crate::postgres::GuardedTransaction;
use crate::proposal_workflow::ProposalSnapshot;

type ProposalApprovalCheck = (String, registry_review_client::ReviewRequestAccepted, Uuid);

impl MutationTransaction {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn proposal_observation(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        doc: &ProposalDocument,
        authority: &ProposalAuthority,
        claims: &VerifiedRequestClaims,
        now: time::OffsetDateTime,
        held: &Value,
        fresh: Option<&crate::review_integration::AcceptedReviewEvidence>,
    ) -> Result<(Value, Option<ProposalApprovalCheck>), MutationError> {
        let id = doc.proposal_id;
        let version = held["submissionVersion"]
            .as_i64()
            .ok_or(MutationError::Unavailable)?;
        let tx = guarded.transaction();
        let row=tx.query_one("SELECT contract_fingerprint,snapshot FROM registry_internal.registry_proposal_submissions
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL",
            &[&doc.action_id,&id,&version]).await.map_err(map_database_error)?;
        let frozen = ProposalSnapshot::from_stored(row.get(1)).map_err(workflow_error)?;
        frozen
            .verify_digest(&crate::proposal_workflow::ProposalKey::new(
                EntityId::new(&doc.action_id).map_err(workflow_error)?,
                RecordId::new(id.to_string()).map_err(workflow_error)?,
            ))
            .map_err(workflow_error)?;
        if frozen.contract_fingerprint().as_str() != row.get::<_, String>(0)
            || i64::from(frozen.version().get()) != version
            || held["effectDigest"] != frozen.effect_digest().as_str()
            || doc.header.submission_version < version
        {
            return Err(MutationError::PreconditionFailed);
        }
        let mut value = json!({"id":id,"actionId":doc.action_id,
            "actionRevision":frozen.contract_fingerprint().as_str(),"submissionVersion":version,
            "effectDigest":frozen.effect_digest().as_str(),"revision":doc.header.workflow_revision});
        let mut pending_check = None;
        // A retained terminal disposition takes priority over a later draft.
        let disposition = 'disposition: {
            if held["application"]["state"] == "applied" {
                let workflow = proposal_store::load(tx, &doc.action_id, id, false).await?;
                let receipt = workflow.application().ok_or(MutationError::Unavailable)?;
                if receipt.version() != frozen.version()
                    || receipt.effect_digest() != frozen.effect_digest()
                    || held["application"]["applicationId"] != receipt.application_id().as_str()
                    || doc.header.state != "applied"
                {
                    return Err(MutationError::Unavailable);
                }
                value["results"] = json!(receipt.result_links());
                break 'disposition "applied";
            }
            if let CompiledProposalReview::Required {
                authority: review, ..
            } = frozen.review_requirement()
            {
                Self::verify_submission_review(tx, registry, doc, &frozen, review).await?;
            } else if held.get("decision").is_some() || !held["review"].is_null() {
                return Err(MutationError::PreconditionFailed);
            }
            if held["application"]["state"] == "cancelled" {
                break 'disposition "cancelled";
            }
            if held["review"]["state"] == "expired" {
                break 'disposition "needs-resubmission";
            }
            if let Some(status @ ("changes-requested" | "rejected")) =
                held["decision"]["status"].as_str()
            {
                if held["review"]["state"] != status {
                    return Err(MutationError::PreconditionFailed);
                }
                value["decision"] = held["decision"].clone();
                break 'disposition status;
            }
            if doc.header.submission_version > version {
                break 'disposition "superseded";
            }
            if held["current"] != true
                || doc.header.state != "submitted"
                || doc.action_revision != frozen.contract_fingerprint().as_str()
            {
                return Err(MutationError::PreconditionFailed);
            }
            if held["application"]["state"] == "blocked" {
                break 'disposition match held["application"]["recovery"].as_str() {
                    Some("rebase" | "revise") => "needs-resubmission",
                    _ => "blocked",
                };
            }
            if held.get("handoffRefusal").is_some() {
                break 'disposition "blocked";
            }
            let progress = review_progress(tx, doc, &frozen).await?;
            use ProposalReviewProgress as Review;
            if matches!(progress, Review::Failed) {
                break 'disposition "blocked";
            }
            if matches!(
                progress,
                Review::ApprovalExpired | Review::Ended | Review::Answered
            ) {
                break 'disposition "needs-resubmission";
            }
            let public = self
                .proposal_public_value(guarded, registry, doc, Some(claims), authority, now)
                .await?;
            if !matches!(progress, Review::NotRequired | Review::Approved) {
                let mut open = public["asks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|ask| ask["state"] == "open" && ask.get("answer").is_none());
                if let Some(ask) = open.next().filter(|_| open.next().is_none()) {
                    if ask.pointer("/links/answer/availability/available")
                        == Some(&Value::Bool(true))
                    {
                        value["askId"] = ask["id"].clone();
                        break 'disposition "open-ask";
                    }
                }
                break 'disposition "pending";
            }
            if frozen.application_policy().is_automatic()
                || held["application"]["mode"] != "manual"
                || held["application"]["state"] != "pending"
                || public.pointer("/links/apply/availability/available") != Some(&Value::Bool(true))
                || public["effectDigest"] != held["effectDigest"]
                || !crate::api::proposals::external_recovery_actor_allowed(
                    frozen.application_policy(),
                    Some(claims),
                )
            {
                break 'disposition "pending";
            }
            let action = proposal_action(registry, &doc.action_id)?;
            let Some(apply) = crate::api::proposals::authorize(
                registry,
                action,
                claims,
                Some(authority.common.access_profile()),
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply),
                Some(id),
                self.party_selection(doc, authority),
            )
            .map(|a| for_same_request(a, authority)) else {
                break 'disposition "pending";
            };
            if let CompiledProposalReview::Required {
                authority: review,
                policy,
                ..
            } = frozen.review_requirement()
            {
                let (stored, accepted) = crate::review_store::load_accepted_binding(
                    guarded.transaction(),
                    &doc.action_id,
                    id,
                    version,
                    frozen.effect_digest().as_str(),
                )
                .await?;
                let result_id = held["review"]["resultId"]
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .ok_or(MutationError::PreconditionFailed)?;
                if *review != stored
                    || !policy.matches(&accepted.policy)
                    || held["decision"]["status"] != "approved"
                {
                    return Err(MutationError::PreconditionFailed);
                }
                let Some(evidence) = fresh else {
                    pending_check = Some((stored, accepted, result_id));
                    break 'disposition "pending";
                };
                if evidence.result_id() != result_id {
                    return Err(MutationError::ProposalReviewResultMismatch);
                }
                verify_current_approval(id, &frozen, Some(evidence))?;
            }
            match self
                .verify_observed_application(guarded, registry, action, doc, &apply, &frozen, now)
                .await
            {
                Ok(()) => "ready-to-apply",
                Err(
                    MutationError::ProposalTargetChanged
                    | MutationError::ProposalGuardFailed(_)
                    | MutationError::ProposalUniqueConflict,
                ) => "needs-resubmission",
                Err(MutationError::PreconditionFailed) => "blocked",
                Err(error) => return Err(error),
            }
        };
        value["disposition"] = json!(disposition);
        Ok((value, pending_check))
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_observed_application(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        doc: &ProposalDocument,
        apply: &ProposalAuthority,
        frozen: &ProposalSnapshot,
        now: time::OffsetDateTime,
    ) -> Result<(), MutationError> {
        let tx = guarded.transaction();
        let id = doc.proposal_id;
        let version = doc.header.submission_version;
        let admission =
            crate::proposal_retention::submission_admission(tx, &self.expected, action, id, frozen)
                .await?;
        // Never acquire external Evidence or invent authorizations on a read.
        if admission.is_none()
            || apply.locks_membership()
            || apply.task_grant.is_some()
            || proposal_store::load_task_authority(tx, &action.id, id, version)
                .await?
                .is_some()
            || !admitted_evidence_guards(action, frozen.application_preconditions()?, admission)?
                .is_empty()
        {
            return Err(MutationError::PreconditionFailed);
        }
        self.verify_proposal_attachment_binding(tx).await?;
        if &crate::attachment_store::manifest(tx, &action.id, id, version).await?
            != frozen.attachments()
        {
            return Err(MutationError::PreconditionFailed);
        }
        let mut targets = proposal_store::load_targets(tx, &action.id, id, version).await?;
        proposal_prepare::validate_frozen_targets(registry, action, frozen, &targets)?;
        if admission == Some(crate::proposal_retention::SubmissionAdmission::Carried) {
            proposal_prepare::name_added_fields(registry, &mut targets)?;
        }
        precheck_frozen_proposal_boundaries_and_disclosure(
            registry, action, apply, frozen, &targets,
        )?;
        self.lock_frozen_scope(
            guarded, registry, action, doc, apply, frozen, None, true, &targets,
        )
        .await?;
        self.verify_frozen_guards(
            guarded, registry, action, doc, apply, frozen, admission, now,
        )
        .await?;
        check_current_proposal_grant(apply)
    }
}
