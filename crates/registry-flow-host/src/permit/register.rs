// SPDX-License-Identifier: Apache-2.0
use super::call::{digest, proof, require, Read, READ};
use super::*;
use chrono::{DateTime, NaiveDate, Utc};
use registry_breg_client::{
    BRegOperationKind, BRegRecordOptions, BaseRegistryClientError, RegistryRecordSingleResponse,
};
use registry_review_protocol::{ContentDigest, HumanIdentity, SubjectBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;

const FIELDS: [&str; 9] = [
    "status",
    "venue",
    "day",
    "socialLevel",
    "firstSubmittedAt",
    "submitterIssuer",
    "submitterClaim",
    "submitterSubject",
    "replacesRevision",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Fields {
    status: String,
    venue: String,
    day: String,
    social_level: Option<u8>,
    first_submitted_at: DateTime<Utc>,
    submitter_issuer: String,
    submitter_claim: String,
    submitter_subject: String,
    replaces_revision: Option<u64>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Submission {
    scope: ContentDigest,
    pub subject: SubjectBinding,
    pub initiator: HumanIdentity,
    pub first_submitted_at: DateTime<Utc>,
    pub venue: String,
    pub day: String,
}

impl Submission {
    pub fn input(&self) -> Result<Read> {
        let read = Read {
            record_id: self.subject.id.clone(),
            revision: self.subject.version.parse().map_err(|_| Error::Invalid)?,
        };
        read.check()?;
        require(self.subject.version == read.revision.to_string())?;
        Ok(read)
    }

    pub fn reference(&self) -> Result<String> {
        Ok(digest(self)?.as_str().to_owned())
    }

    pub fn initiator_reference(&self) -> Result<String> {
        Ok(digest(&self.initiator)?.as_str().to_owned())
    }

    fn verify(&self, c: &PermitInstallation) -> Result<()> {
        self.subject.check().map_err(|_| Error::Invalid)?;
        self.initiator.check().map_err(|_| Error::Invalid)?;
        let read = self.input()?;
        require(
            self.subject.source == c.source
                && self.subject.subject_type == c.record_type
                && self.initiator.issuer == c.initiator_issuer
                && self.initiator.principal_claim == c.initiator_claim
                && !self.venue.trim().is_empty()
                && self.venue.chars().count() <= 80
                && self
                    .day
                    .parse::<NaiveDate>()
                    .is_ok_and(|d| d.to_string() == self.day)
                && self.subject.digest == subject_digest(&read, &self.venue, &self.day)?,
        )
    }
}

fn subject_digest(read: &Read, venue: &str, day: &str) -> Result<ContentDigest> {
    digest(
        &json!({"recordId": read.record_id, "revision": read.revision, "venue": venue, "day": day}),
    )
}

pub(super) fn breg_error(error: BaseRegistryClientError) -> Error {
    match error.status() {
        Some(401 | 403) => Error::Denied,
        _ if matches!(error, BaseRegistryClientError::Token(_)) => Error::Denied,
        _ if error.is_outcome_unknown()
            || matches!(error, BaseRegistryClientError::Transport { .. }) =>
        {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

impl PermitOwner {
    pub(super) async fn check_read(&self) -> Result<()> {
        let c = &self.config;
        let meta = self
            .read
            .registry_contract(Some(&c.read_profile))
            .await
            .map_err(breg_error)?
            .value;
        let path = format!("/v1/records/{}/{{record_id}}", c.record_route);
        if meta.registry_identifier() != c.source
            || !meta.operations().iter().any(|op| {
                op.kind() == &BRegOperationKind::Get
                    && op.method() == "GET"
                    && op.path() == path
                    && op.source_record_type() == c.record_type
                    && op.response_record_type() == c.record_type
                    && op.access_profile() == c.read_profile
                    && op.required_capabilities().is_empty()
                    && FIELDS.iter().all(|api| {
                        op.fields().iter().any(|f| {
                            f.api_name() == *api
                                && op.readable_fields().iter().any(|n| n == f.identifier())
                        })
                    })
            })
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    async fn record(&self, read: &Read) -> Result<RegistryRecordSingleResponse> {
        read.check()?;
        self.check_read().await?;
        let options = BRegRecordOptions::default()
            .access_profile(&self.config.read_profile)
            .map_err(|_| Error::Incompatible)?
            .select(FIELDS)
            .map_err(|_| Error::Incompatible)?;
        self.read
            .get_record(&self.config.record_route, &read.record_id, &options)
            .await
            .map(|response| response.value)
            .map_err(breg_error)
    }

    pub(super) async fn load(&self, request: &Invocation, input: &Read) -> Result<Observation> {
        self.project(request, input, self.record(input).await?)
    }

    pub(super) fn project(
        &self,
        request: &Invocation,
        input: &Read,
        record: RegistryRecordSingleResponse,
    ) -> Result<Observation> {
        let c = &self.config;
        input.check()?;
        require(
            record.meta.registry_id == c.source
                && record.meta.record_type_id == c.record_type
                && record.data.record_id == input.record_id,
        )?;
        let revision: u64 = record
            .data
            .revision_id
            .parse()
            .map_err(|_| Error::Invalid)?;
        require(
            record.data.revision_id == revision.to_string()
                && revision >= input.revision
                && revision <= 9_007_199_254_740_991,
        )?;
        // A selected but unset optional BReg field is JSON null. Only the
        // typed optional fields may be absent from the business projection.
        let fields: Fields =
            serde_json::from_value(serde_json::to_value(record.data.domain_data)?)?;
        require(
            fields.status == "submitted"
                && fields.social_level.is_none_or(|level| level <= 99)
                && fields
                    .replaces_revision
                    .is_none_or(|n| n > 0 && n < revision),
        )?;
        if revision != input.revision {
            require(
                fields
                    .replaces_revision
                    .is_some_and(|prior| prior >= input.revision),
            )?;
            return Ok(Observation::Confirmed {
                output: json!({"status":"superseded"}),
                evidence: json!({"recordId": input.record_id, "revision": revision,
                    "replacesRevision":fields.replaces_revision,"reviewedRevision":input.revision}),
                completed_at: None,
            });
        }
        let submission = Submission {
            scope: self.scope(request, &request.step)?,
            subject: SubjectBinding {
                source: c.source.clone(),
                subject_type: c.record_type.clone(),
                id: input.record_id.clone(),
                version: revision.to_string(),
                digest: subject_digest(input, &fields.venue, &fields.day)?,
            },
            initiator: HumanIdentity {
                issuer: fields.submitter_issuer,
                principal_claim: fields.submitter_claim,
                subject: fields.submitter_subject,
            },
            first_submitted_at: fields.first_submitted_at,
            venue: fields.venue,
            day: fields.day,
        };
        submission.verify(c)?;
        let mut output = json!({"status":"current", "application":submission.reference()?,
            "initiator":submission.initiator_reference()?, "venue":submission.venue, "day":submission.day});
        if let Some(level) = fields.social_level {
            output["socialLevel"] = json!(level);
        }
        Ok(Observation::Confirmed {
            output,
            evidence: serde_json::to_value(submission)?,
            completed_at: None,
        })
    }

    pub(super) fn submission(&self, request: &Invocation, reference: &str) -> Result<Submission> {
        let (step, prior) = proof(request, READ)?;
        let original: Submission = serde_json::from_value(prior["evidence"].clone())?;
        original.verify(&self.config)?;
        require(
            original.scope == self.scope(request, step)? && original.reference()? == reference,
        )?;
        Ok(original)
    }

    /// Check for an authoritative replacement. A newer revision by itself
    /// does not prove supersession, particularly after an ambiguous write.
    pub(super) async fn replacement(
        &self,
        request: &Invocation,
        original: &Submission,
    ) -> Result<Option<Value>> {
        let (step, _) = proof(request, READ)?;
        let mut read = request.clone();
        read.step = step.to_owned();
        match self.load(&read, &original.input()?).await? {
            Observation::Confirmed {
                output, evidence, ..
            } if output["status"] == "superseded" => Ok(Some(evidence)),
            Observation::Confirmed { evidence, .. }
                if evidence == serde_json::to_value(original)? =>
            {
                Ok(None)
            }
            _ => Err(Error::Invalid),
        }
    }
}
