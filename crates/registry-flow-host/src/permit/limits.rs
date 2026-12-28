// SPDX-License-Identifier: Apache-2.0
//! A checked display value and its original owner reference are inseparable.
//! The office owns the answers. The registering authority checks the same
//! display and the approval for the current revision when committing.
use super::action::Decision;
use super::call::{require, ASK};
use super::register::Submission;
use super::round::Body;
use super::*;
use registry_casework_client::{ReviewAnswerReference, ReviewAnswerSubmission};
use registry_review_protocol::ReviewResultStatus;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const PLACES: &str = "public_places";
pub(super) const FIRE: &str = "fire_safety";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    pub site: String,
    pub access: String,
    pub capacity: i64,
    pub conditions: String,
}

impl PermitOwner {
    pub(super) fn read_limits(&self, values: &Value) -> Result<(Value, Option<Limits>)> {
        let mut other = values.clone();
        if !self.with_attendance() {
            return Ok((other, None));
        }
        let mut fields = Map::new();
        let object = other.as_object_mut().ok_or(Error::Invalid)?;
        for name in ["site", "access", "capacity", "conditions"] {
            fields.insert(name.into(), object.remove(name).ok_or(Error::Invalid)?);
        }
        let limits: Limits = serde_json::from_value(Value::Object(fields))?;
        require(
            limits.site == "free"
                && limits.access == "clear"
                && (0..=10000).contains(&limits.capacity)
                && limits.conditions.chars().count() <= 200,
        )?;
        Ok((other, Some(limits)))
    }

    pub(super) fn reviewed_facts(
        &self,
        r: &Invocation,
        original: &Submission,
        band: &str,
        attendance: i64,
        limits: &Limits,
    ) -> Result<Value> {
        require(
            self.answers.len() == 2
                && self.answers.contains_key(PLACES)
                && self.answers.contains_key(FIRE),
        )?;
        let mut answers = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let expected = serde_json::to_value(limits)?;
        let mut facts = Map::new();
        let subject = original.reference()?;
        let steps = r.protected["steps"].as_object().ok_or(Error::Invalid)?;
        for (step, prior) in steps.iter().filter(|(_, v)| v["operation"] == ASK) {
            let Decision {
                round,
                result,
                replacement,
            } = serde_json::from_value(prior["evidence"].clone())?;
            let pin = self.answers.get(&result.policy.id).ok_or(Error::Invalid)?;
            round.check_for(&self.config, &pin.policy)?;
            // This also validates any public reason. It stays in the producer's
            // evidence, outside the display and the required answer references.
            round.check_result(&result)?;
            let Body::Timed(timed) = &round.submission else {
                return Err(Error::Invalid);
            };
            require(
                !step.is_empty()
                    && step != &r.step
                    && round.scope == self.scope(r, step)?
                    && replacement.is_none()
                    && round.correlation.as_ref() == Some(&subject)
                    && prior["acceptance"] == serde_json::to_value(round.acceptance()?)?
                    && matches!(timed.expires_after_seconds, 172800 | 259200 | 345600)
                    && timed.request
                        == self.question_body(
                            r,
                            step,
                            original,
                            &pin.policy,
                            &timed.request.requester_reference,
                        )?
                    && result.status == ReviewResultStatus::Answered
                    && result.outcome.as_deref() == Some("found")
                    && !result.request_id.is_nil()
                    && !result.result_id.is_nil()
                    && seen.insert(result.request_id)
                    && seen.insert(result.result_id),
            )?;
            let mut output = pin.project(result.outcome.as_deref(), result.result.as_ref())?;
            output["subject"] = json!(subject);
            require(prior["output"] == output)?;
            for key in pin.fields.keys() {
                require(
                    expected.get(key) == output.get(key)
                        && facts.insert(key.clone(), output[key].clone()).is_none(),
                )?;
            }
            let binding = ReviewAnswerReference {
                request_id: result.request_id,
                result_id: result.result_id,
                submission_digest: result.submission_digest,
            };
            require(answers.insert(pin.policy.id.clone(), binding).is_none())?;
        }
        require(answers.len() == self.answers.len() && expected == Value::Object(facts))?;
        let mut display = expected;
        display["venue"] = json!(original.venue);
        display["day"] = json!(original.day);
        display["attendance"] = json!(attendance);
        display["band"] = json!(band);
        Ok(serde_json::to_value(ReviewAnswerSubmission {
            display,
            answers,
        })?)
    }
}
