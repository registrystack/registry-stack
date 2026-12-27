// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_review_protocol::{canonical_bytes, ContentDigest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

pub(crate) const READ: &str = "register.read";
pub(crate) const ASK: &str = "offices.ask";
pub(crate) const REVIEW: &str = "offices.review";
pub(crate) const ISSUE: &str = "register.action";
// Wire names of the installed projection and immediate Action. Neither
// a free-form Action nor a caller-selected read surface is supported.
pub(crate) const ACTION: &str = "issue_permit";
pub(crate) const ATTENDANCE: &str = "permit_review_attendance";
pub(crate) const CURRENT: &str = "permit_review_current";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Read {
    pub record_id: String,
    pub revision: u64,
}

impl Read {
    pub fn check(&self) -> Result<()> {
        let id = Uuid::parse_str(&self.record_id).map_err(|_invalid_record_id| Error::Invalid)?;
        require(
            !id.is_nil()
                && self.record_id == id.to_string()
                && (1..=9_007_199_254_740_991).contains(&self.revision),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub subject: String,
    pub venue: String,
    pub day: String,
    pub band: String,
    pub attendance: Option<i64>,
    #[serde(skip)]
    pub limits: Option<super::limits::Limits>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issue {
    pub application: String,
    pub approval: String,
    pub band: String,
    #[serde(skip)]
    pub limits: Option<super::limits::Limits>,
}

pub(super) enum Call {
    Read(Read),
    Review(Review),
    Ask(super::answers::Question),
    Issue(Issue),
}

impl PermitOwner {
    pub(crate) fn with_attendance(&self) -> bool {
        self.config.read_profile == ATTENDANCE
    }

    pub(super) fn call(&self, request: &Invocation) -> Result<Call> {
        require(
            !request.run.is_nil()
                && request.protected.is_object()
                && request.deadline_seconds.is_none_or(|s| {
                    matches!(request.operation.as_str(), REVIEW | ASK)
                        && (1..=i64::from(u32::MAX)).contains(&s)
                })
                && [
                    &request.step,
                    &request.service_role,
                    &request.operation_key,
                    &request.binding_revision,
                    &request.destination,
                    &request.audience,
                ]
                .iter()
                .all(|s| !s.trim().is_empty()),
        )?;
        let values = &request.call["values"];
        if request.operation == ASK {
            let pin = self.answer(request)?;
            let mut expected = json!({"step":request.step,"operation":ASK,"policy":pin.policy.id,"office":pin.office,"values":values});
            if self.with_attendance() {
                require(matches!(
                    request.deadline_seconds,
                    Some(172800 | 259200 | 345600)
                ))?;
                expected["version"] = json!(pin.policy.version);
            }
            require(request.call == expected)?;
            return Ok(Call::Ask(serde_json::from_value(values.clone())?));
        }
        let (key, setting) = match request.operation.as_str() {
            READ if self.with_attendance() && request.call["projection"] == CURRENT => {
                ("projection", CURRENT)
            }
            READ => ("projection", self.config.read_profile.as_str()),
            REVIEW => ("policy", self.config.policy.id.as_str()),
            ISSUE => ("action", ACTION),
            _ => return Err(Error::Invalid),
        };
        let mut expected = json!({"operation":request.operation, "step":request.step,
            (key):setting,"values":values});
        if self.with_attendance() && request.operation == REVIEW {
            require(request.deadline_seconds.is_none())?;
            expected["version"] = json!(self.config.policy.version);
        }
        require(request.call == expected)?;
        match request.operation.as_str() {
            READ => {
                let read: Read = serde_json::from_value(values.clone())?;
                read.check()?;
                Ok(Call::Read(read))
            }
            REVIEW => {
                require(self.with_attendance() == values.get("attendance").is_some())?;
                let (values, limits) = self.read_limits(values)?;
                let mut input: Review = serde_json::from_value(values)?;
                input.limits = limits;
                Ok(Call::Review(input))
            }
            ISSUE => {
                let (values, limits) = self.read_limits(values)?;
                let mut input: Issue = serde_json::from_value(values)?;
                input.limits = limits;
                Ok(Call::Issue(input))
            }
            _ => Err(Error::Invalid),
        }
    }

    /// The host checks live registrations. Also bind stored proof to the
    /// exact installation and run so it cannot be moved between bindings.
    pub(super) fn scope(&self, request: &Invocation, step: &str) -> Result<ContentDigest> {
        let c = &self.config;
        digest(&json!({
            "run":request.run,"step":step,"role":request.service_role,"revision":request.binding_revision,
            "register":[c.register_url.as_str(),c.source,c.record_type,c.record_route,c.read_profile,c.issue_profile],
            "office":[c.office_url.as_str(),c.producer_profile,c.producer_id,c.policy],
            "actor":[c.initiator_issuer,c.initiator_claim],
        }))
    }
}

pub(super) fn digest(value: &impl Serialize) -> Result<ContentDigest> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(value).map_err(crate::invalid_review)?,
    ))
}

pub(super) fn require(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or(Error::Invalid)
}

/// References are resolved by confirmed owner operation, never by assuming
/// a particular BPMN step name or by matching two equal business values.
pub(super) fn proof<'a>(request: &'a Invocation, operation: &str) -> Result<(&'a str, &'a Value)> {
    let steps = request.protected["steps"]
        .as_object()
        .ok_or(Error::Invalid)?;
    let mut matching = steps.iter().filter(|(_, s)| s["operation"] == operation);
    let (id, value) = matching.next().ok_or(Error::Invalid)?;
    require(!id.is_empty() && *id != request.step && matching.next().is_none())?;
    Ok((id, value))
}
