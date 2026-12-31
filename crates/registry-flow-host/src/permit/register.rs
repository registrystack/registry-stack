// SPDX-License-Identifier: Apache-2.0
use super::call::{digest, proof, require, Read, ATTENDANCE, CURRENT, READ};
use super::*;
use chrono::{DateTime, NaiveDate, Utc};
use registry_breg_client::{
    BRegOperationKind, BRegRecordOptions, BaseRegistryClientError, RegistryRecordSingleResponse,
};
use registry_flow::{Predecessor, VerifiedEvent};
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
    attendance: Option<i64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attendance: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub current_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    predecessor: Option<Predecessor>,
}

/// A confirmed end to the reviewed submission, with private register evidence.
pub(super) enum Change {
    Superseded(Value),
    Withdrawn(Value),
}

impl Change {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Superseded(_) => "superseded",
            Self::Withdrawn(_) => "withdrawn",
        }
    }

    pub fn confirmed(self) -> Observation {
        Observation::Confirmed {
            output: json!({"status":self.status()}),
            evidence: match self {
                Self::Superseded(proof) | Self::Withdrawn(proof) => proof,
            },
            completed_at: None,
        }
    }
}

/// Only the admission verifier can establish the admitted revision's lineage
/// when the selected read excludes replacesRevision.
fn predecessor(request: &Invocation, read: &Read) -> Result<Option<Predecessor>> {
    let Some(value) = request.protected.get("producer") else {
        return Ok(None);
    };
    let event: VerifiedEvent = serde_json::from_value(value.clone())?;
    require(
        event.event_type == "application_submitted"
            && event.object_type == "application"
            && event.action_id.is_none()
            && u64::try_from(event.revision) == Ok(read.revision),
    )?;
    match event.predecessor {
        Predecessor::Absent => Ok(None),
        Predecessor::Revision(n) if !(1..event.revision).contains(&n) => Err(Error::Invalid),
        first_or_prior => Ok(Some(first_or_prior)),
    }
}

impl Submission {
    pub fn input(&self) -> Result<Read> {
        let read = Read {
            record_id: self.subject.id.clone(),
            revision: self
                .subject
                .version
                .parse()
                .map_err(|_invalid_subject_revision| Error::Invalid)?,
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
        self.subject.check().map_err(crate::invalid_review)?;
        self.initiator.check().map_err(crate::invalid_review)?;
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
                && match (c.read_profile.as_str(), self.attendance) {
                    (ATTENDANCE, Some(1..=10000)) => self.predecessor.is_some(),
                    ("permit_review", None) => !self.current_only && self.predecessor.is_none(),
                    _ => false,
                }
                && self.subject.digest
                    == subject_digest(&read, &self.venue, &self.day, self.attendance)?,
        )
    }
}

fn subject_digest(
    read: &Read,
    venue: &str,
    day: &str,
    attendance: Option<i64>,
) -> Result<ContentDigest> {
    let mut facts =
        json!({"recordId": read.record_id, "revision": read.revision, "venue": venue, "day": day});
    if let Some(count) = attendance {
        facts["attendance"] = json!(count);
    }
    digest(&facts)
}

pub(crate) fn breg_error(error: BaseRegistryClientError) -> Error {
    if let BaseRegistryClientError::Token(missing) = error {
        return crate::no_token(missing);
    }
    match error.status() {
        _ if crate::register::foreign(&error) => Error::Unavailable,
        Some(401 | 403) => Error::Denied,
        // The gateway of the register asks to wait. Nothing is refused.
        Some(429) => Error::Unavailable,
        _ if error.is_outcome_unknown()
            || matches!(error, BaseRegistryClientError::Transport { .. }) =>
        {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

/// Never combine a reduced read with evidence from another record or revision.
pub(super) fn bind_lineage(
    record: &mut RegistryRecordSingleResponse,
    proof: RegistryRecordSingleResponse,
) -> Result<()> {
    require(
        proof.meta == record.meta
            && proof.data.record_id == record.data.record_id
            && proof.data.revision_id == record.data.revision_id
            && proof.data.domain_data.len() == 1
            && proof.data.domain_data.contains_key("replacesRevision")
            && !record.data.domain_data.contains_key("replacesRevision"),
    )?;
    record.data.domain_data.extend(proof.data.domain_data);
    Ok(())
}

impl PermitOwner {
    fn fields(&self, current_only: bool) -> Vec<&'static str> {
        let mut fields = FIELDS.to_vec();
        if self.with_attendance() {
            if current_only {
                fields.retain(|f| *f != "replacesRevision");
            }
            fields.push("attendance");
        }
        fields
    }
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
                    && self.fields(false).iter().all(|api| {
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

    async fn record(&self, read: &Read, fields: Vec<&str>) -> Result<RegistryRecordSingleResponse> {
        read.check()?;
        self.check_read().await?;
        let options = BRegRecordOptions::default()
            .access_profile(&self.config.read_profile)
            .map_err(|_invalid_read_profile| Error::Incompatible)?
            .select(fields)
            .map_err(|_invalid_field_selection| Error::Incompatible)?;
        self.read
            .get_record(&self.config.record_route, &read.record_id, &options)
            .await
            .map(|response| response.value)
            .map_err(breg_error)
    }

    pub(super) async fn load(&self, request: &Invocation, input: &Read) -> Result<Observation> {
        let current_only = request.call["projection"] == CURRENT;
        let mut record = self.record(input, self.fields(current_only)).await?;
        if current_only && self.revision(input, &record)? > input.revision {
            // The notice proves the admitted revision's predecessor, not the
            // newer one's. Fetch only that field under the same checked grant.
            require(
                record
                    .data
                    .domain_data
                    .get("status")
                    .is_some_and(|s| s == "submitted" || s == "withdrawn"),
            )?;
            let prior = self.record(input, vec!["replacesRevision"]).await?;
            bind_lineage(&mut record, prior)?;
        }
        self.project(request, input, record)
    }

    fn revision(&self, input: &Read, record: &RegistryRecordSingleResponse) -> Result<u64> {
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
            .map_err(|_invalid_record_revision| Error::Invalid)?;
        require(
            record.data.revision_id == revision.to_string()
                && revision >= input.revision
                && revision <= 9_007_199_254_740_991,
        )?;
        Ok(revision)
    }

    pub(super) fn project(
        &self,
        request: &Invocation,
        input: &Read,
        record: RegistryRecordSingleResponse,
    ) -> Result<Observation> {
        let c = &self.config;
        let revision = self.revision(input, &record)?;
        let lineage = predecessor(request, input)?;
        // A selected but unset optional BReg field is JSON null. Only the
        // typed optional fields may be absent from the business projection.
        let current_only = request.call["projection"] == CURRENT;
        let has_prior = record.data.domain_data.contains_key("replacesRevision");
        require(record.data.domain_data.contains_key("attendance") == self.with_attendance())?;
        if self.with_attendance() {
            let needs_prior_field = !current_only || revision > input.revision;
            require(lineage.is_some() && has_prior == needs_prior_field)?;
        }
        let fields: Fields =
            serde_json::from_value(serde_json::to_value(record.data.domain_data)?)?;
        let withdrawn = fields.status == "withdrawn";
        require(
            (fields.status == "submitted" || withdrawn)
                && fields.social_level.is_none_or(|level| level <= 99)
                && fields
                    .replaces_revision
                    .is_none_or(|n| n > 0 && n < revision),
        )?;
        if withdrawn {
            // The guarded withdrawal changes only status. A gap could hide a
            // different submission. Require the exact signed lineage as well.
            require(revision == input.revision + 1 && has_prior && lineage.is_some())?;
        } else if revision != input.revision {
            require(
                fields
                    .replaces_revision
                    .is_some_and(|prior| prior >= input.revision),
            )?;
            return Ok(Change::Superseded(
                json!({"recordId": input.record_id, "revision": revision,
                    "replacesRevision":fields.replaces_revision,"reviewedRevision":input.revision}),
            )
            .confirmed());
        }
        // A withdrawal preserves the predecessor of the submitted revision.
        if let Some(prior) = lineage.filter(|_| has_prior) {
            let observed = match fields.replaces_revision {
                Some(n) => Predecessor::Revision(i64::try_from(n).map_err(|_| Error::Invalid)?),
                None => Predecessor::FirstSubmission,
            };
            require(prior == observed)?;
        }
        let submission = Submission {
            scope: self.scope(request, &request.step)?,
            subject: SubjectBinding {
                source: c.source.clone(),
                subject_type: c.record_type.clone(),
                id: input.record_id.clone(),
                version: input.revision.to_string(),
                digest: subject_digest(input, &fields.venue, &fields.day, fields.attendance)?,
            },
            initiator: HumanIdentity {
                issuer: fields.submitter_issuer,
                principal_claim: fields.submitter_claim,
                subject: fields.submitter_subject,
            },
            first_submitted_at: fields.first_submitted_at,
            venue: fields.venue,
            day: fields.day,
            attendance: fields.attendance,
            current_only,
            // Keep the original reference format for earlier single-office runs.
            predecessor: if self.with_attendance() {
                lineage
            } else {
                None
            },
        };
        submission.verify(c)?;
        let mut output = json!({"status":"current", "application":submission.reference()?,
            "initiator":submission.initiator_reference()?, "venue":submission.venue, "day":submission.day});
        if let Some(level) = fields.social_level {
            output["socialLevel"] = json!(level);
        }
        if let Some(count) = submission.attendance {
            output["attendance"] = json!(count);
        }
        if withdrawn {
            // Bind every reviewed fact (including the rating) to the original
            // protected read before closing office work.
            if let Some(prior) = request.protected["steps"].get(&request.step) {
                require(
                    prior["output"] == output
                        && prior["evidence"] == serde_json::to_value(&submission)?,
                )?;
            }
            return Ok(Change::Withdrawn(json!({
                "recordId":input.record_id,"reviewedRevision":input.revision,
                "revision":revision,"application":output["application"],
                "replacesRevision":fields.replaces_revision
            }))
            .confirmed());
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
        if self.with_attendance() {
            require(predecessor(request, &original.input()?)? == original.predecessor)?;
        }
        require(
            original.scope == self.scope(request, step)? && original.reference()? == reference,
        )?;
        Ok(original)
    }

    /// A newer revision alone cannot settle a review or an ambiguous write.
    pub(super) async fn change(
        &self,
        request: &Invocation,
        original: &Submission,
    ) -> Result<Option<Change>> {
        let (step, _) = proof(request, READ)?;
        let mut read = request.clone();
        read.step = step.to_owned();
        if original.current_only {
            read.call["projection"] = json!(CURRENT);
        }
        match self.load(&read, &original.input()?).await? {
            Observation::Confirmed {
                output, evidence, ..
            } if output["status"] == "superseded" => Ok(Some(Change::Superseded(evidence))),
            Observation::Confirmed {
                output, evidence, ..
            } if output["status"] == "withdrawn"
                && evidence["application"] == original.reference()? =>
            {
                Ok(Some(Change::Withdrawn(evidence)))
            }
            Observation::Confirmed { evidence, .. }
                if evidence == serde_json::to_value(original)? =>
            {
                Ok(None)
            }
            _ => Err(Error::Invalid),
        }
    }
}
