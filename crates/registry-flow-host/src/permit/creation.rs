// SPDX-License-Identifier: Apache-2.0
//! Derive publication evidence only from a confirmed Action and the immutable
//! revision it created. The reader cannot supply an identifier or timestamp.
use super::action::Command;
use super::call::{proof, require, ACTION, ISSUE, READ, REVIEW};
use super::limits::Limits;
use super::register::{breg_error, Submission};
use super::*;
use crate::documents::{CommittedPermit, Publication};
use registry_breg_client::{BRegCreationRevision, BRegRecordOptions};
use registry_casework_client::ReviewAnswerSubmission;
use registry_review_protocol::{ContentDigest, ReviewContext, ReviewResultStatus};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Registration {
    scope: ContentDigest,
    receipt: Value,
    creation: BRegCreationRevision,
    fields: Value,
    approval_request: Uuid,
    approval_result: Uuid,
}

fn id(v: &Value) -> Result<Uuid> {
    let raw = v.as_str().ok_or(Error::Invalid)?;
    let id = Uuid::parse_str(raw).map_err(|_invalid_receipt_id| Error::Invalid)?;
    require(!id.is_nil() && id.to_string() == raw)?;
    Ok(id)
}

fn fields(original: &Submission, band: &str, limits: &Limits) -> Value {
    json!({"applicationId":original.subject.id,"band":band,"site":limits.site,
        "access":limits.access,"capacity":limits.capacity,"conditions":limits.conditions})
}

impl Registration {
    fn verify(&self, original: &Submission, expected: &Value) -> Result<CommittedPermit> {
        let permit = id(&self.receipt["results"]["permit"]["recordId"])?;
        let invocation = id(&self.receipt["applicationId"])?;
        require(
            self.receipt
                == json!({"action":ACTION,"applicationId":invocation,"results":{
            "application":{"recordType":original.subject.subject_type,
                "recordId":original.subject.id,"revision":original.input()?.revision+1},
            "permit":{"recordType":"permit","recordId":permit,"revision":1}}})
                && self.creation.record_identifier() == permit.to_string()
                && self.creation.record_type_identifier() == "permit"
                && self.fields == *expected,
        )?;
        let capacity = self.fields["capacity"].as_i64().ok_or(Error::Invalid)?;
        require(
            original
                .attendance
                .is_some_and(|n| (n..=10000).contains(&capacity)),
        )?;
        Ok(CommittedPermit {
            permit: permit.to_string(),
            issued_at: self
                .creation
                .created_at()
                .parse()
                .map_err(|_invalid_creation_time| Error::Invalid)?,
            capacity,
            conditions: self.fields["conditions"]
                .as_str()
                .ok_or(Error::Invalid)?
                .to_owned(),
        })
    }
}

fn output(committed: &CommittedPermit) -> Result<Value> {
    let mut result = serde_json::to_value(committed)?;
    result["status"] = json!("committed");
    Ok(result)
}

impl PermitOwner {
    pub(super) async fn read_creation(
        &self,
        r: &Invocation,
        command: &Command,
        observation: Observation,
    ) -> Result<Observation> {
        let Observation::Confirmed {
            output, evidence, ..
        } = observation
        else {
            return Err(Error::Invalid);
        };
        let permit = output["permit"].as_str().ok_or(Error::Invalid)?;
        let options = BRegRecordOptions::default()
            .access_profile("permit_readback")
            .map_err(|_invalid_readback_profile| Error::Incompatible)?;
        let document = self
            .read
            .get_record_revision("permits", permit, 1, &options)
            .await
            .map_err(breg_error)?
            .value;
        let revision = registry_platform_canonical_json::parse_json_strict(document.as_bytes())
            .map_err(|_may_quote_revision_data| Error::Invalid)?;
        self.creation(r, command, &evidence, &revision)
    }

    pub(super) fn creation(
        &self,
        r: &Invocation,
        command: &Command,
        receipt: &Value,
        doc: &Value,
    ) -> Result<Observation> {
        let permit = id(&receipt["results"]["permit"]["recordId"])?;
        let creation = BRegCreationRevision::from_document(&permit.to_string(), doc)
            .map_err(|_unverified_creation_revision| Error::Invalid)?;
        require(
            doc["meta"]["registryId"] == self.config.source
                && doc["meta"]["datasetId"] == self.config.source,
        )?;
        let binding = Registration {
            scope: self.scope(r, &r.step)?,
            receipt: receipt.clone(),
            creation,
            fields: doc["data"]["domainData"].clone(),
            approval_request: id(&command.inputs["approvalRequestId"])?,
            approval_result: id(&command.inputs["approvalResultId"])?,
        };
        let mut expected = json!({});
        for name in [
            "applicationId",
            "band",
            "site",
            "access",
            "capacity",
            "conditions",
        ] {
            expected[name] = command.inputs.get(name).ok_or(Error::Invalid)?.clone();
        }
        let committed = binding.verify(&command.original, &expected)?;
        Ok(Observation::Confirmed {
            output: output(&committed)?,
            evidence: serde_json::to_value(binding)?,
            completed_at: None,
        })
    }

    pub(crate) fn publication(&self, r: &Invocation) -> Result<Publication> {
        let (_, read) = proof(r, READ)?;
        let application = read["output"]["application"]
            .as_str()
            .ok_or(Error::Invalid)?;
        let original = self.submission(r, application)?;
        require(
            self.with_attendance() && read["output"]["attendance"] == json!(original.attendance),
        )?;
        let (_, review) = proof(r, REVIEW)?;
        let context: ReviewContext =
            serde_json::from_value(review["evidence"]["round"]["submission"]["context"].clone())?;
        let ReviewContext::Submitted { snapshot } = context else {
            return Err(Error::Invalid);
        };
        let approved: ReviewAnswerSubmission = serde_json::from_value(snapshot)?;
        let band = approved.display["band"].as_str().ok_or(Error::Invalid)?;
        let (_, limits) = self.read_limits(&approved.display)?;
        let limits = limits.ok_or(Error::Invalid)?;
        let decision = self.decision(r, &original, band, Some(&limits))?;
        let review = decision.result;
        let committed = match (review.status, review.outcome.as_deref()) {
            (ReviewResultStatus::Approved, Some("approved"))
                if review.public_reason.is_none() && review.result.is_none() =>
            {
                let (step, action) = proof(r, ISSUE)?;
                let issued: Registration = serde_json::from_value(action["evidence"].clone())?;
                require(
                    issued.scope == self.scope(r, step)?
                        && issued.approval_request == review.request_id
                        && issued.approval_result == review.result_id,
                )?;
                let committed = issued.verify(&original, &fields(&original, band, &limits))?;
                require(output(&committed)? == action["output"])?;
                Some(committed)
            }
            (ReviewResultStatus::Rejected, Some("rejected")) if review.result.is_none() => {
                let reason = review.public_reason.as_ref().ok_or(Error::Invalid)?;
                require(
                    !reason.trim().is_empty()
                        && reason.chars().count() <= 128
                        && !reason.chars().any(char::is_control)
                        && !r.protected["steps"]
                            .as_object()
                            .ok_or(Error::Invalid)?
                            .values()
                            .any(|s| s["operation"] == ISSUE),
                )?;
                None
            }
            _ => return Err(Error::Invalid),
        };
        Ok(Publication {
            application: application.to_owned(),
            initiator: original.initiator,
            acceptance: decision.round.receipt,
            review,
            committed,
        })
    }
}
