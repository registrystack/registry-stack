// SPDX-License-Identifier: Apache-2.0
//! A question is a bounded display projection and a separately authenticated
//! receipt. It never gives the worker permission to perform an Action.

use super::call::{require, ASK};
use super::register::Submission;
use super::*;
use registry_casework_client::ReviewPolicyClosure;
use registry_flow_core::{Field, Fields, Type};
use registry_platform_httputil::client::TokenProvider;
use registry_review_protocol::{PolicyBinding, ReviewContext, ReviewCreateRequest, ReviewWork};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) struct AnswerPin {
    pub policy: PolicyBinding,
    pub office: String,
    status: Field,
    pub fields: Fields,
    pub token: Arc<dyn TokenProvider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Question {
    subject: String,
    venue: String,
    day: String,
}

// Check every finite choice with Flow's own wire rules, including decimal
// strings. Otherwise rely only on bounds guaranteed by the declared type.
fn fits(field: &Field, source: &Value) -> bool {
    if let Some(value) = source.get("const") {
        return field.accepts(value);
    }
    if let Some(values) = source.get("enum") {
        return values
            .as_array()
            .is_some_and(|values| !values.is_empty() && values.iter().all(|v| field.accepts(v)));
    }
    match (source["type"].as_str(), field.kind) {
        (Some("integer"), Type::Integer) => {
            field.accepts(&source["minimum"]) && field.accepts(&source["maximum"])
        }
        (Some("boolean"), Type::Boolean) => true,
        (Some("string"), Type::Date) => source["format"] == "date",
        (Some("string"), Type::String) => {
            let Some(max) = source["maxLength"].as_u64() else {
                return false;
            };
            // Casework counts characters. Each may take four UTF-8 bytes.
            !field.nonblank_without_controls
                && source["minLength"].as_u64().unwrap_or_default()
                    >= u64::from(field.minimum_chars())
                && field
                    .maximum_length
                    .is_some_and(|n| max <= u64::from(n.get()))
                && field
                    .maximum_utf8_bytes
                    .is_none_or(|n| max <= u64::from(n.get()) / 4)
        }
        _ => false,
    }
}

impl AnswerPin {
    pub(crate) fn new(
        policy: PolicyBinding,
        office: String,
        outputs: &Fields,
        token: Arc<dyn TokenProvider>,
    ) -> Result<Self> {
        let status = outputs.get("status").ok_or(Error::Incompatible)?.clone();
        let fields = outputs
            .iter()
            .filter(|(_, field)| field.on.iter().any(|k| k.as_str() == "answered"))
            .map(|(name, field)| (name.clone(), field.clone()))
            .collect();
        Ok(Self {
            policy,
            office,
            status,
            fields,
            token,
        })
    }

    pub(super) fn check_result(&self, policy: &ReviewPolicyClosure) -> Result<()> {
        let schema = policy.result_schema.as_ref().ok_or(Error::Denied)?;
        let properties = schema["properties"].as_object().ok_or(Error::Denied)?;
        let required = schema["required"].as_array().ok_or(Error::Denied)?;
        // Casework verifies a closed object. Pattern properties can still
        // admit extra names. The native projection requires every selected
        // field even when a Flow consumer would accept its absence.
        // Every offered outcome must have a projection below. A field check
        // alone cannot catch an extra outcome or an incompatible result rule.
        let [stage] = policy.stages.as_slice() else {
            return Err(Error::Denied);
        };
        // Supersession follows a separate terminal path outside the policy outcomes.
        let mut found = false;
        for outcome in &policy.outcomes {
            if !stage.offers_outcome(&outcome.id) {
                continue;
            }
            // An answer has no declared destination for a mandatory public reason.
            if !matches!(
                serde_json::to_value(outcome.public_reason)?.as_str(),
                Some("none" | "optional")
            ) {
                return Err(Error::Denied);
            }
            match (outcome.id.as_str(), outcome.result_required) {
                ("found", true) if self.status.accepts(&json!("answered")) => found = true,
                ("unable", false) if self.status.accepts(&json!("unable")) => {}
                _ => return Err(Error::Denied),
            }
        }
        if !found
            || schema.get("patternProperties").is_some()
            || properties.len() != self.fields.len()
            || required.len() != self.fields.len()
        {
            return Err(Error::Denied);
        }
        for (name, field) in &self.fields {
            let source = properties.get(name).ok_or(Error::Denied)?;
            if !required.iter().any(|key| key == name) || !fits(field, source) {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    pub(super) fn project(&self, outcome: Option<&str>, result: Option<&Value>) -> Result<Value> {
        // Casework checks every supplied result against the same schema.
        // Check the selected fields even when they stay in protected evidence.
        if let Some(result) = result {
            let fields = result.as_object().ok_or(Error::Invalid)?;
            require(
                fields.len() == self.fields.len()
                    && self.fields.iter().all(|(name, field)| {
                        fields.get(name).is_some_and(|value| field.accepts(value))
                    }),
            )?;
        }
        match (outcome, result) {
            (Some("unable"), _) => Ok(json!({"status":"unable"})),
            (Some("found"), Some(Value::Object(fields))) => {
                let mut out = json!({"status":"answered"});
                for (name, value) in fields {
                    out[name] = value.clone();
                }
                Ok(out)
            }
            _ => Err(Error::Invalid),
        }
    }
}

impl PermitOwner {
    pub(super) fn correlation(&self, r: &Invocation) -> Result<Option<String>> {
        if r.operation == ASK && self.with_attendance() {
            return Ok(Some(
                r.call["values"]["subject"]
                    .as_str()
                    .ok_or(Error::Invalid)?
                    .to_owned(),
            ));
        }
        Ok(None)
    }
    pub(crate) fn accepts_questions(&self) -> bool {
        !self.answers.is_empty()
    }

    pub(crate) fn install_answers(&mut self, pins: Vec<AnswerPin>) -> Result<()> {
        if pins.is_empty() || !self.answers.is_empty() {
            return Err(Error::Incompatible);
        }
        let mut answers = BTreeMap::new();
        for pin in pins {
            let id = pin.policy.id.clone();
            if pin.policy.check().is_err()
                || id == self.config.policy.id
                || pin.office.is_empty()
                || pin.fields.is_empty()
                || ["receipt", "status", "completedAt"]
                    .iter()
                    .any(|key| pin.fields.contains_key(*key))
                || answers.insert(id, pin).is_some()
            {
                return Err(Error::Incompatible);
            }
        }
        self.answers = answers;
        Ok(())
    }

    pub(super) fn answer(&self, r: &Invocation) -> Result<&AnswerPin> {
        let id = r.call["policy"].as_str().ok_or(Error::Invalid)?;
        let pin = self.answers.get(id).ok_or(Error::Denied)?;
        require(r.operation == ASK && r.call["office"] == pin.office)?;
        Ok(pin)
    }

    pub(super) fn selection(&self, r: &Invocation) -> Result<Option<&AnswerPin>> {
        if r.operation == ASK {
            self.answer(r).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn policy(&self, r: &Invocation) -> Result<&PolicyBinding> {
        Ok(self
            .selection(r)?
            .map_or(&self.config.policy, |pin| &pin.policy))
    }

    pub(super) fn question(
        &self,
        r: &Invocation,
        q: &Question,
    ) -> Result<(Submission, ReviewCreateRequest)> {
        let pin = self.answer(r)?;
        let original = self.submission(r, &q.subject)?;
        require(
            r.protected["initiator"] == original.initiator_reference()?
                && original.venue == q.venue
                && original.day == q.day,
        )?;
        let request = self.question_body(r, &r.step, &original, &pin.policy, &r.operation_key)?;
        Ok((original, request))
    }

    pub(super) fn question_body(
        &self,
        r: &Invocation,
        step: &str,
        original: &Submission,
        policy: &PolicyBinding,
        key: &str,
    ) -> Result<ReviewCreateRequest> {
        // A second question under the same policy needs independent work.
        // Reconstruct it from the checked route even when checking old evidence.
        let work = match r.protected.get("repeated") {
            None => None,
            Some(Value::Array(steps)) if steps.iter().any(|id| id == step) => Some(ReviewWork {
                procedure: r.protected["process"]
                    .as_str()
                    .ok_or(Error::Invalid)?
                    .to_owned(),
                step: step.to_owned(),
                round: 1,
            }),
            Some(Value::Array(_)) => None,
            _ => return Err(Error::Invalid),
        };
        let request = ReviewCreateRequest {
            policy: policy.clone().into(),
            subject: original.subject.clone(),
            requester_reference: key.to_owned(),
            title: None,
            first_submitted_at: Some(original.first_submitted_at),
            initiator: Some(original.initiator.clone()),
            context: ReviewContext::Submitted {
                snapshot: json!({"venue":original.venue,"day":original.day}),
            },
            changed_inputs: None,
            compared_submission_digest: None,
            work,
            result_constraints: None,
        };
        request.check().map_err(|_| Error::Invalid)?;
        Ok(request)
    }
}
