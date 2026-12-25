// SPDX-License-Identifier: Apache-2.0
//! A predicted request and the answer or decision an office gives in an
//! example. The saved request supplies every value sent. Nothing here decides
//! a route.
use super::{
    invalid, late_ending, verify_within, worded, wrong, Clock, Elapsed, Placement, Prediction,
    Response, Values, DEADLINE_RESULT, MAXIMUM_PUBLIC_REASON_BYTES, MAXIMUM_VALUE, PENDING_EXIT,
};
use crate::{
    authoring::planner::draft::located::listed,
    authoring::planner::{
        lines,
        question::{
            Ask, Own, Purpose, CLOSED_EXIT, COULD_NOT_DO, DONE, REASON_FIELD, RESULT_FIELD,
        },
        InstalledOffer,
    },
    scenarios::ReminderStatus,
    CoordinatorError, Result,
};
use chrono::{DateTime, Duration, SecondsFormat};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};

/// Evaluate the saved request with the sample start and earlier answers.
/// Its mapping holds only literals and references, never a calculation.
/// `supplied` gives the value at a path of an earlier visit.
pub(super) fn request(
    input: &Value,
    start: &Values,
    supplied: &dyn Fn(&str, &str) -> Result<Option<Value>>,
) -> Result<Value> {
    member(input, start, supplied)?.ok_or_else(invalid)
}

/// One member of the request, or nothing when the request leaves it out.
fn member(
    input: &Value,
    start: &Values,
    supplied: &dyn Fn(&str, &str) -> Result<Option<Value>>,
) -> Result<Option<Value>> {
    match input["type"].as_str() {
        Some("fields") => {
            let fields = input["fields"].as_object().ok_or_else(invalid)?;
            let mut object = json!({});
            for (key, input) in fields {
                if let Some(value) = member(input, start, supplied)? {
                    object[key] = value;
                }
            }
            Ok(Some(object))
        }
        Some("literal") => Ok(Some(input["value"].clone())),
        Some("input") => {
            let path = input["path"].as_str().ok_or_else(invalid)?;
            let value = path.strip_prefix('/').and_then(|field| start.get(field));
            value.map(|value| Some(json!(value))).ok_or_else(invalid)
        }
        Some("step") => {
            let step = input["step"].as_str().ok_or_else(invalid)?;
            let visit = step.strip_prefix("wait-").unwrap_or(step);
            supplied(visit, input["path"].as_str().ok_or_else(invalid)?)
        }
        _ => Err(invalid()),
    }
}

/// The displayed facts of one evaluated request. An owner's instructions and
/// the text in place of an answer that this step cannot have are fixed, so
/// nobody has to confirm them in each example.
pub(super) fn shown(request: &Value, ask: &Ask) -> Result<Values> {
    let mut shown = super::restore::values(&request["context"]["snapshot"])?;
    if let Some((name, _)) = ask.own.and_then(Own::instructions) {
        shown.remove(name);
    }
    for (name, _) in ask.results_of() {
        let fixed = [lines::NOT_ASKED, lines::NOT_ALWAYS_ASKED];
        if shown
            .get(&name.0)
            .is_some_and(|text| fixed.contains(&text.as_str()))
        {
            shown.remove(&name.0);
        }
    }
    Ok(shown)
}

/// The policy as an office that uses the general one would return it.
fn sample_policy(request: &Value) -> Value {
    let id = &request["policy"]["id"];
    json!({"id":id,"version":"1","digest":sha256_uri(id.to_string().as_bytes())})
}

// The sample supplies a Messaging outcome, never a dispatch or a delivery claim.
// The simulator alone decides whether a pending observation consumes it.
pub(super) fn reminder_reply(status: ReminderStatus, index: usize) -> Value {
    match status {
        ReminderStatus::Accepted => {
            let id = format!("00000000-0002-4000-8000-{:012}", index + 1);
            let links = registry_messaging_core::MessageLinks::for_message(&id);
            json!({"type":"success","value":{"id":id,"status":"queued","links":links}})
        }
        ReminderStatus::Refused => json!({"type":"refused","code":"product-forbidden"}),
        ReminderStatus::Retryable => json!({"type":"retryable","code":"credential-unavailable"}),
        ReminderStatus::Uncertain => json!({"type":"uncertain","code":"transport-uncertain"}),
    }
}

impl Prediction {
    /// Whether an office can give this result to such a request.
    pub(super) fn fits(&self, installed: &InstalledOffer, ask: &Ask) -> Result<()> {
        let result = self.result.as_str();
        let timed = ask.timed();
        let mut results = installed
            .exits
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        results.extend(timed.then_some(DEADLINE_RESULT));
        self.one_of(&results, Some(installed))?;
        if let Some(response) = &self.response {
            if !timed {
                return Err(wrong(
                    "/response",
                    "The sample answer to a question arrives at once.",
                    "Remove its response, or predict pending-at-limit (No answer in time) without one.",
                ));
            }
            // The owner predicts this status, or that the wait or the whole
            // procedure ends first. The simulator alone decides which.
            if !ask.records(response.status.as_str())
                || (self.result != response.status
                    && result != PENDING_EXIT
                    && result != DEADLINE_RESULT)
            {
                return Err(wrong(
                    "/response/status",
                    "The sample decision does not go with the predicted result.",
                    format!("Give the sample decision one of the recorded statuses: {}. Predict that status, pending-at-limit (No answer in time) or procedure-deadline (Procedure deadline reached).", listed(installed.exits.iter().filter(|exit| ask.records(exit)).map(|exit| worded(exit, Some(installed))))),
                ));
            }
        }
        self.only(if timed {
            &["response", "reminder", "lostReply"]
        } else {
            &["response", "lostReply"]
        })?;
        let answers = ask.results_of().map(|(name, _)| name);
        let names = ask.show.keys().chain(answers);
        let names = names.map(|name| name.0.as_str());
        // A public reason that an earlier office left out is not shown, and no
        // answer of an office that this procedure does not ask.
        let query = self.query()?;
        let given = names.filter(|name| !ask.optional(name) || query.contains_key(*name));
        // An office reads the whole public reason of an earlier one.
        verify_within(query, &given.collect::<Vec<_>>(), "/query", |name| {
            if ask.optional(name) {
                MAXIMUM_PUBLIC_REASON_BYTES
            } else {
                MAXIMUM_VALUE
            }
        })?;
        if ask.own.is_some() {
            // The office has to say why it could not answer. With an answer it can.
            let settled = !matches!(result, PENDING_EXIT | CLOSED_EXIT | DEADLINE_RESULT);
            let needed = result == COULD_NOT_DO || (settled && self.output.is_some());
            let names = needed.then_some(&[REASON_FIELD][..]);
            return self.supplies_within(names, MAXIMUM_PUBLIC_REASON_BYTES);
        }
        let expose = installed.work.expose.as_ref();
        let names = expose
            .filter(|output| output.on_exit == self.result)
            .map(|output| {
                super::fields(installed.service.role(&output.produces)?).ok_or_else(invalid)
            })
            .transpose()?;
        self.supplies(names.as_deref())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn answer(
        &self,
        index: usize,
        visit: usize,
        placement: &Placement,
        installed: &InstalledOffer,
        ask: &Ask,
        request: &Value,
        (clock, elapsed): (&Clock, u64),
    ) -> Result<(Value, Value)> {
        let result = self.result.as_str();
        self.fits(installed, ask)?;
        let prepared = shown(request, ask)?;
        let query = self.query()?;
        if &prepared != query {
            let what = match ask.purpose {
                Purpose::Answer => "question",
                Purpose::Approval => "request",
            };
            let fields = super::differing(query, &prepared);
            return Err(CoordinatorError::new(
                "scenario.expectation",
                format!("The prepared {what} differs from the expected {what} in {fields}."),
            )
            .at("example.json", format!("/expect/reads/{index}"))
            .suggest(
                "Check the fields shown to the office and the earlier results that supply them.",
            ));
        }
        let number = self
            .id
            .strip_prefix("work-")
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        let turn = visit.checked_sub(1).ok_or_else(invalid)?;
        let (subject, policy) = if ask.own.is_some() {
            // The digest covers what is asked, not the name of the procedure.
            let sent = crate::own_work::complete(request.clone(), "procedure", &self.id)?;
            (sent["subject"].clone(), sample_policy(request))
        } else {
            (request["subject"].clone(), request["policy"].clone())
        };
        let accepted = json!({
            "requestId":format!("{turn:08}-0001-4000-8000-{number:012}"),
            "subject":subject,"policy":policy,
            "submissionDigest":sha256_uri(request.to_string().as_bytes())
        });
        let reply = json!({"type":"success","value":accepted});
        if result == PENDING_EXIT {
            placement.wait().ok_or_else(invalid)?;
        }
        let (result, after) = match &self.response {
            Some(response) => (response.status.as_str(), response.after_seconds.get()),
            None if result == PENDING_EXIT || (ask.timed() && result == DEADLINE_RESULT) => {
                return Ok((reply, json!({"type":"timeout"})))
            }
            None => (result, 0),
        };
        let recorded = clock.at(elapsed + u64::from(after))?;
        let time = |at: DateTime<_>| at.to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut value = accepted;
        value["resultId"] = json!(format!("{turn:08}-0002-4000-8000-{number:012}"));
        value["completedAt"] = json!(time(recorded));
        value["availableUntil"] = json!(time(recorded + Duration::days(90)));
        let closed = ask.closed().contains(&result);
        value["status"] = json!(match (ask.purpose, closed) {
            (Purpose::Approval, _) => result,
            (Purpose::Answer, false) => "answered",
            (Purpose::Answer, true) => "cancelled",
        });
        if !closed && ask.own.is_some() {
            if result == COULD_NOT_DO {
                value["outcome"] = json!(COULD_NOT_DO);
            } else {
                value["outcome"] = json!(DONE);
                value["result"] = json!({(RESULT_FIELD):result});
            }
            if let Some(reason) = self.output.as_ref().and_then(|o| o.get(REASON_FIELD)) {
                value[REASON_FIELD] = json!(reason);
            }
        } else if !closed {
            // An answer is an outcome. A decision's policy names its outcomes
            // freely and nothing reads them, so the status stands in here.
            value["outcome"] = json!(result);
            if let Some(output) = &self.output {
                value["result"] = json!(output);
            }
        }
        Ok((reply, json!({"type":"event","value":value})))
    }

    /// Read a prediction back from the reply and answer kept in a fixture.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn answered(
        id: LocalId,
        visit: usize,
        path_idx: usize,
        fixture: &Value,
        installed: &InstalledOffer,
        request: &Value,
        (clock, elapsed): (&Clock, u64),
    ) -> Result<(Self, u64)> {
        let ask = installed.ask().ok_or_else(invalid)?;
        let decides = ask.purpose == Purpose::Approval;
        let timed = ask.timed();
        let wait_id = format!("wait-{id}");
        let wait = &fixture["waits"][&wait_id];
        let reminder = fixture["expect"]["reminders"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["step"] == wait_id && item["visit"] == visit + 1)
            })
            .map(|item| serde_json::from_value(item["status"].clone()).map_err(|_| invalid()))
            .transpose()?;
        let answer = if wait["type"] == "events" {
            wait["values"].get(visit).ok_or_else(invalid)?
        } else {
            &wait["value"]
        };
        let result = if wait["type"] == "timeout" {
            PENDING_EXIT
        } else if decides {
            answer["status"].as_str().ok_or_else(invalid)?
        } else if answer["status"] == "answered" {
            let given = if ask.own.is_some() && answer["outcome"] == DONE {
                &answer["result"][RESULT_FIELD]
            } else {
                &answer["outcome"]
            };
            given.as_str().ok_or_else(invalid)?
        } else {
            CLOSED_EXIT
        };
        // The expected path keeps the owner's prediction apart from the time
        // of the decision. Reopening never compares that time with the limit.
        let gateway = format!("result-{id}");
        let path = fixture["expect"]["path"].as_array().ok_or_else(invalid)?;
        let overtaken =
            timed && path.get(path_idx + 2).and_then(Value::as_str) != Some(gateway.as_str());
        let mut response = None;
        let mut decision_elapsed = elapsed;
        if timed && wait["type"] != "timeout" {
            let recorded = answer["completedAt"]
                .as_str()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .ok_or_else(invalid)?;
            let after = (recorded.to_utc() - clock.at(elapsed)?).num_seconds();
            let after_u64 = u64::try_from(after).map_err(|_| invalid())?;
            decision_elapsed = elapsed + after_u64;
            if after != 0 || overtaken {
                response = Some(Response {
                    status: LocalId::new(result).map_err(|_| invalid())?,
                    after_seconds: u32::try_from(after)
                        .ok()
                        .and_then(|after| Elapsed::new(after).ok())
                        .ok_or_else(invalid)?,
                });
            }
        }
        let stopped = fixture["expect"]["state"] == "deadline-exceeded"
            && path_idx + 2 == path.len()
            && path.last().and_then(Value::as_str) == Some(wait_id.as_str());
        // A first step that keeps waiting ends just before the case does.
        let limit = late_ending(&id);
        let stopped =
            stopped || path.get(path_idx + 2).and_then(Value::as_str) == Some(limit.as_str());
        let result = if timed && stopped {
            DEADLINE_RESULT
        } else if overtaken {
            PENDING_EXIT
        } else {
            result
        };
        let supplied = installed
            .work
            .expose
            .as_ref()
            .is_some_and(|output| output.on_exit.as_str() == result);
        let reason = answer[REASON_FIELD].as_str().filter(|_| ask.own.is_some());
        let output = match reason {
            Some(text) => Some(Values::from([(REASON_FIELD.to_owned(), text.to_owned())])),
            None => supplied
                .then(|| super::restore::values(&answer["result"]))
                .transpose()?,
        };
        Ok((
            Self {
                id,
                query: Some(shown(request, &ask)?),
                result: LocalId::new(result).map_err(|_| invalid())?,
                output,
                refusal_code: None,
                echo: None,
                pending: None,
                observations: None,
                response,
                reminder,
                lost_reply: false,
                revision: None,
            },
            decision_elapsed,
        ))
    }
}
