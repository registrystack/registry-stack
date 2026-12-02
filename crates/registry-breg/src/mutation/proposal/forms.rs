// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{
    api::proposals::FormMutation,
    data::{validate_field_value, FieldValue},
    model::CompiledAdditionalForm,
    problem_location::RequestLocation,
};
use registry_platform_authcommon::FailedCheck;

fn digest(action: &str, id: &str, form: &CompiledAdditionalForm) -> String {
    crate::artifacts::additional_form_contract(action, id, &form.inputs)["digest"]
        .as_str()
        .expect("an additional form contract has a digest")
        .to_owned()
}

pub(super) async fn insert(
    tx: &Transaction<'_>,
    action: &CompiledAction,
    document: &ProposalDocument,
    authority: &ProposalAuthority,
    entry: &FormMutation<'_>,
    actor: &str,
) -> Result<(Uuid, Vec<String>), MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let form = proposal
        .additional_forms
        .get(entry.id)
        .ok_or(MutationError::FormUndeclared)?;
    if !authority
        .permission(proposal)
        .is_some_and(|grant| grant.writable_forms.contains(entry.id))
    {
        return Err(MutationError::AuthorizationRefused(
            FailedCheck::AccessProfile,
        ));
    }
    for key in entry.values.keys() {
        if !form.inputs.iter().any(|input| &input.api_name == key) {
            let path = if crate::logical_names::valid_api_name(key) {
                RequestLocation::action_input(key)
            } else {
                return Err(MutationError::InvalidRequest);
            };
            return Err(MutationError::InvalidRequestAt(path));
        }
    }
    for input in &form.inputs {
        let valid = entry
            .values
            .get(&input.api_name)
            .map_or(!input.required, |value| {
                validate_field_value(FieldValue::Json(value), &input.field_type)
            });
        if !valid {
            return Err(MutationError::InvalidRequestAt(
                RequestLocation::action_input(&input.api_name),
            ));
        }
    }
    if entry.values.is_empty() {
        return Err(MutationError::InvalidRequest);
    }
    let input_ids = form
        .inputs
        .iter()
        .filter(|input| entry.values.contains_key(&input.api_name))
        .map(|input| input.id.clone())
        .collect();
    let count = count(tx, document, entry.id).await?;
    if count >= i64::from(form.maximum_count) {
        return Err(MutationError::FormLimitReached);
    }
    let id = Uuid::new_v4();
    tx.execute(
        "INSERT INTO registry_internal.registry_proposal_form_entries
            (action_id,proposal_id,submission_version,form_id,entry_id,input,contract_digest,added_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        &[&document.action_id,&document.proposal_id,&document.header.submission_version,
          &entry.id,&id,&json!(entry.values),&digest(&action.id,entry.id,form),&actor],
    ).await.map_err(map_database_error)?;
    Ok((id, input_ids))
}

async fn count(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    form: &str,
) -> Result<i64, MutationError> {
    Ok(tx
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_form_entries
         WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND form_id=$4",
            &[
                &document.action_id,
                &document.proposal_id,
                &document.header.submission_version,
                &form,
            ],
        )
        .await
        .map_err(map_database_error)?
        .get(0))
}

pub(super) async fn items(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    form_id: Option<&str>,
    cited: Option<&[Uuid]>,
    forms: &BTreeMap<String, CompiledAdditionalForm>,
) -> Result<Vec<Value>, MutationError> {
    let rows = tx
        .query(
            "SELECT entry_id,form_id,input,contract_digest,added_at
         FROM registry_internal.registry_proposal_form_entries
         WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
           AND detail_erased_at IS NULL AND ($4::text IS NULL OR form_id=$4)
           AND ($5::uuid[] IS NULL OR entry_id=ANY($5))
         ORDER BY added_at,entry_id",
            &[
                &document.action_id,
                &document.proposal_id,
                &document.header.submission_version,
                &form_id,
                &cited,
            ],
        )
        .await
        .map_err(map_database_error)?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let id: Uuid = row.get(0);
            let form_id: String = row.get(1);
            let retained_digest: String = row.get(3);
            let mut item = json!({"id":id,"addedAt":row.get::<_,chrono::DateTime<chrono::Utc>>(4)});
            if forms
                .get(&form_id)
                .is_some_and(|form| digest(&document.action_id, &form_id, form) == retained_digest)
            {
                item["input"] = row.get(2);
            } else {
                item["contractChanged"] = json!(true);
            }
            item
        })
        .collect())
}

impl MutationTransaction {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn append_forms(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        current: &ProposalAuthority,
        claims: &crate::api::VerifiedRequestClaims,
        permission: &crate::model::CompiledProposalPermission,
        read: Option<&ProposalAuthority>,
        value: &mut Value,
    ) -> Result<(), MutationError> {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Ok(());
        };
        if proposal.additional_forms.is_empty() {
            return Ok(());
        }
        let write = crate::api::proposals::authorize(
            registry,
            action,
            claims,
            Some(current.common.access_profile()),
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add),
            Some(document.proposal_id),
            self.party_selection(document, current),
        );
        let write = match write {
            Some(authority) if !permission.writable_forms.is_empty() => link_readable(
                self.check_proposal_document(tx, registry, document, &authority, false)
                    .await,
            )?
            .then_some(authority),
            _ => None,
        };
        let refusal = if write.is_none() {
            None
        } else if document.header.state == "applied" {
            Some(LinkRefusal::AlreadyApplied)
        } else if document.header.state == "rejected" {
            Some(LinkRefusal::Rejected)
        } else if document.header.state != "submitted" || document.header.current_proposal_erased {
            Some(LinkRefusal::WrongState)
        } else if document.blocked_reason.as_deref() == Some("application-refused") {
            Some(LinkRefusal::ReviseInput)
        } else if document.blocked_reason.as_deref() == Some("application-rebase") {
            Some(LinkRefusal::TargetChanged)
        } else if document.blocked_reason.is_some()
            || document.action_revision != action.definition_revision
        {
            Some(LinkRefusal::PackageChanged)
        } else {
            let workflow =
                proposal_store::load(tx, &action.id, document.proposal_id, false).await?;
            match workflow.current_proposal() {
                Some(frozen) => match review_progress(tx, document, frozen).await? {
                    ProposalReviewProgress::Pending | ProposalReviewProgress::Retrying => None,
                    ProposalReviewProgress::Rejected => Some(LinkRefusal::ReviewRejected),
                    ProposalReviewProgress::ChangesRequested => Some(LinkRefusal::ChangesRequested),
                    _ => Some(LinkRefusal::ReviewEnded),
                },
                None => Some(LinkRefusal::WrongState),
            }
        };
        let mut visible = Map::new();
        for (id, form) in &proposal.additional_forms {
            let mut description = json!({"id":id,"maximumCount":form.maximum_count});
            if read.is_some() && permission.readable_forms.contains(id) {
                let mut entries =
                    items(tx, document, Some(id), None, &proposal.additional_forms).await?;
                for entry in &mut entries {
                    entry["submissionVersion"] = json!(document.header.submission_version);
                }
                description["items"] = json!(entries);
            }
            if let Some(write) = write
                .as_ref()
                .filter(|_| permission.writable_forms.contains(id))
            {
                let refusal = match refusal {
                    None if count(tx, document, id).await? >= i64::from(form.maximum_count) => {
                        Some(LinkRefusal::LimitReached)
                    }
                    other => other,
                };
                description["links"] = json!({"add":{
                    "method":"POST","path":format!("/v1/proposals/{}/additional-forms/{id}",document.proposal_id),
                    "accessProfile":write.common.access_profile(),"operation":"add",
                    "ifMatch":self.proposal_etag(document,write)?,
                    "availability":ProposalAvailability::new(document.header.workflow_revision as u64,refusal)
                }});
            }
            if description.get("items").is_some() || description.get("links").is_some() {
                visible.insert(id.clone(), description);
            }
        }
        if !visible.is_empty() {
            value["additionalForms"] = Value::Object(visible);
        }
        Ok(())
    }
}
