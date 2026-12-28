// SPDX-License-Identifier: Apache-2.0
//! A question is a bounded display projection and a separately authenticated
//! receipt. It never gives the worker permission to perform an Action.

use super::call::{require, ASK};
use super::register::Submission;
use super::*;
use registry_platform_httputil::client::TokenProvider;
use registry_review_protocol::{PolicyBinding, ReviewContext, ReviewCreateRequest};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(crate) struct AnswerPin {
    pub policy: PolicyBinding,
    pub office: String,
    pub fields: BTreeSet<String>,
    pub token: Arc<dyn TokenProvider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Question {
    subject: String,
    venue: String,
    day: String,
}

impl AnswerPin {
    pub(super) fn project(&self, outcome: Option<&str>, result: Option<&Value>) -> Result<Value> {
        match (outcome, result) {
            (Some("unable"), None) => Ok(json!({"status":"unable"})),
            (Some("found"), Some(Value::Object(fields))) => {
                // Check the exact selected names before handing the result to
                // the checked plan for its normal field and type checks.
                require(
                    fields.len() == self.fields.len()
                        && fields.keys().all(|name| self.fields.contains(name)),
                )?;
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
                    .any(|key| pin.fields.contains(*key))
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
        let request = self.question_body(&original, &pin.policy, &r.operation_key)?;
        Ok((original, request))
    }

    pub(super) fn question_body(
        &self,
        original: &Submission,
        policy: &PolicyBinding,
        key: &str,
    ) -> Result<ReviewCreateRequest> {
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
            work: None,
            result_constraints: None,
        };
        request.check().map_err(|_| Error::Invalid)?;
        Ok(request)
    }
}
