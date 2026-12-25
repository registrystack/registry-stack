// SPDX-License-Identifier: Apache-2.0
//! Reopen a generated fixture without running the procedure to infer a prediction.
use super::{
    asked, destination, invalid, is_late_ending, predicted_exits, tabled, validate_collection,
    Choices, Clock, Example, Offers, Prediction, Starts, Values, CORRECTION_OVERDUE_EXIT,
    DEADLINE_RESULT, PENDING_EXIT,
};
use crate::{
    authoring::planner::{event::SAMPLE_TIME, question::Purpose, record_read::NEXT_EXIT},
    Result,
};
use registry_platform_yaml::{LocalId, Reader};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;

pub(in crate::authoring::planner::draft) fn restore(
    bytes: &[u8],
    choices: &Choices,
    starts: &Starts,
    offers: &Offers,
    bindings: &Value,
) -> Result<Example> {
    let mut fixture = Reader::new("fixture.yaml")
        .scan(bytes)
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?
        .to_json_value();
    let mut lost = take_lost(&mut fixture);
    let expect = &fixture["expect"];
    // These are the external reads. A request to an office has a reply and a
    // wait instead, so a path that only asks an office has none.
    let reads = expect["reads"]
        .as_array()
        .filter(|rows| rows.len() <= 64)
        .ok_or_else(invalid)?;
    let selected = choices.start.as_ref().ok_or_else(invalid)?;
    let fields = super::event_fields(starts.get(selected).ok_or_else(invalid)?.1)?;
    let event = &fixture["source"]["event"];
    let sample = fields
        .into_values()
        .map(|path| {
            let value = event
                .pointer(path)
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            Ok((path.to_owned(), value.to_owned()))
        })
        .collect::<Result<Values>>()?;
    let mut events = fixture["source"]
        .get("comparisonEvents")
        .map(super::Events::deserialize)
        .transpose()
        .map_err(|_| invalid())?
        .unwrap_or_default();
    if events.insert(selected.clone(), sample).is_some() {
        return Err(invalid());
    }
    let start = values(&expect["input"])?;
    let started_at = fixture["admittedAt"].as_str().ok_or_else(invalid)?;
    let started_at = (started_at != SAMPLE_TIME).then(|| started_at.to_owned());
    let clock = Clock::new(started_at.as_deref(), choices)?;
    // The route gives the order of reads and questions together.
    let mut predictions = Vec::new();
    let mut visits = std::collections::BTreeMap::<String, usize>::new();
    let mut elapsed = 0;
    let mut decision_elapsed = 0;
    for (path_idx, step) in expect["path"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .enumerate()
    {
        let Some(placement) = choices.placements.iter().find(|p| *step == p.id) else {
            continue;
        };
        let visit = {
            let count = visits.entry(placement.id.clone()).or_default();
            let current = *count;
            *count += 1;
            current
        };
        let installed = offers.get(placement.selected()).ok_or_else(invalid)?;
        let sent = || {
            let input = &bindings[&placement.id]["input"];
            let ask = installed.ask();
            let decides = ask.is_some_and(|ask| ask.purpose == Purpose::Approval);
            let supplied = |visit: &str, path: &str| {
                super::supplied(choices, offers, &predictions, (visit, path), decides)
            };
            asked::request(input, &start, &supplied)
        };
        let mut predicted = if let Some(read) = installed.record() {
            // A repeated reading either brings a new version or runs out of time.
            let path = expect["path"].as_array().ok_or_else(invalid)?;
            let result = match path.get(path_idx + 1).and_then(Value::as_str) {
                None if expect["state"] == "deadline-exceeded" => DEADLINE_RESULT,
                next if visit == 0 || next == destination(choices, &placement.id, NEXT_EXIT) => {
                    NEXT_EXIT
                }
                _ => CORRECTION_OVERDUE_EXIT,
            };
            let (predicted, new_elapsed) = Prediction::recorded(
                id(step)?,
                visit,
                result,
                &fixture,
                installed,
                read,
                &sent()?,
                (&clock, decision_elapsed),
            )?;
            if let Some(next_elapsed) = new_elapsed {
                elapsed = next_elapsed;
            }
            predicted
        } else if let Some(disp) = installed.disposition() {
            let sent = sent()?;
            let prior = super::disposed::prior_revision(
                choices,
                offers,
                bindings,
                placement.id.as_str(),
                &predictions,
            )?;
            Prediction::disposed(
                id(step)?,
                predictions.len(),
                &fixture,
                installed,
                disp,
                &sent,
                prior,
            )?
        } else if let Some(func) = installed.service_function() {
            let expected = if func.after().is_some() {
                super::called::expected_reference(
                    choices,
                    offers,
                    bindings,
                    placement.id.as_str(),
                    &fixture["replies"],
                )?
            } else {
                values(&sent()?)?
            };
            Prediction::called(id(step)?, predictions.len(), &fixture, func, &expected)?
        } else if installed.ask().is_some() {
            let sent = sent()?;
            let (predicted, decided_at) = Prediction::answered(
                id(step)?,
                visit,
                path_idx,
                &fixture,
                installed,
                &sent,
                (&clock, elapsed),
            )?;
            decision_elapsed = decided_at;
            elapsed += predicted.elapsed(placement, installed, &clock, elapsed)?;
            predicted
        } else {
            let read = reads
                .iter()
                .filter(|read| read["step"] == *step)
                .nth(visit)
                .ok_or_else(invalid)?;
            let predicted = prediction(read, (visit, path_idx), &fixture, choices, offers)?;
            elapsed += predicted.elapsed(placement, installed, &clock, elapsed)?;
            predicted
        };
        predicted.lost_reply = lost.remove(&(placement.id.clone(), visit));
        predictions.push(predicted);
    }
    let example = Example {
        id: id(&fixture["id"])?,
        started_at,
        events,
        start,
        reads: predictions,
        comparison_reads: fixture
            .get("comparisonReads")
            .map(Vec::deserialize)
            .transpose()
            .map_err(|_| invalid())?,
        ending: (expect["state"] != "deadline-exceeded"
            && !expect["outcome"]["value"]
                .as_str()
                .is_some_and(is_late_ending))
        .then(|| id(&expect["outcome"]["value"]))
        .transpose()?,
        office: expect.get("followUp").map(id).transpose()?,
    };
    validate_collection(std::slice::from_ref(&example))?;
    // Reconstruction must account for every byte, including the source event,
    // intermediate observations, elapsed time, named path and absent follow-up.
    if !starts.contains_key(choices.start.as_ref().ok_or_else(invalid)?)
        || example
            .fixture(choices, starts, offers, bindings, None)?
            .as_bytes()
            != bytes
    {
        return Err(invalid());
    }
    Ok(example)
}

/// Take the lost replies out, so that each visit has the one reply it used.
/// The caller compares the whole fixture again with these put back.
fn take_lost(fixture: &mut Value) -> BTreeSet<(String, usize)> {
    let mut lost = BTreeSet::new();
    let steps = fixture["recovery"].as_object().cloned().unwrap_or_default();
    for step in steps.keys() {
        let Some(replies) = fixture["replies"][step].as_array_mut() else {
            continue;
        };
        let mut visit = 0;
        replies.retain(|reply| {
            if *reply == super::lost() {
                lost.insert((step.clone(), visit));
                return false;
            }
            visit += 1;
            true
        });
    }
    lost
}

fn id(value: &Value) -> Result<LocalId> {
    LocalId::deserialize(value).map_err(|_| invalid())
}

pub(super) fn values(value: &Value) -> Result<Values> {
    Values::deserialize(value).map_err(|_| invalid())
}

fn prediction(
    read: &Value,
    (visit, path_idx): (usize, usize),
    fixture: &Value,
    choices: &Choices,
    offers: &Offers,
) -> Result<Prediction> {
    let step = id(&read["step"])?;
    let placement = choices
        .placements
        .iter()
        .find(|p| p.id == step.as_str())
        .ok_or_else(invalid)?;
    let installed = offers.get(placement.selected()).ok_or_else(invalid)?;
    let offer = installed.work;
    let observation = installed.observation();
    let (reply, terminal, earlier) = if observation.is_some() {
        let wait = &fixture["waits"][format!("wait-{step}")];
        let responses = wait
            .get("visits")
            .map_or(&wait["responses"], |visits| &visits[visit])
            .as_array()
            .ok_or_else(invalid)?;
        let (last, earlier) = responses.split_last().ok_or_else(invalid)?;
        (earlier.first().unwrap_or(last), last, earlier.len())
    } else {
        let value = &fixture["replies"][step.as_str()][visit]["value"];
        (value, value, 0)
    };
    // A provider's copy of a field must never replace the predicted request.
    let query = values(&read["input"]["query"])?;
    let mut echo = Values::new();
    for key in offer.query.keys() {
        let value = reply["body"][&key.0].as_str().ok_or_else(invalid)?;
        echo.insert(key.0.clone(), value.to_owned());
    }
    let mut result = id(terminal.pointer(installed.decision()).ok_or_else(invalid)?)?;
    let pending = if observation.is_some_and(|poll| poll.pending_result == result) {
        result = LocalId::new(PENDING_EXIT).map_err(|_| invalid())?;
        None
    } else {
        let count = u32::try_from(earlier).map_err(|_| invalid())?;
        (count > 0).then_some(count)
    };
    let mut observations = None;
    if let Some(table) = offer
        .classification
        .as_ref()
        .filter(|table| table.on_result == result)
    {
        let mut codes = Values::new();
        for (name, observation) in &table.observations {
            let code = terminal
                .pointer(&observation.path.0)
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            codes.insert(name.to_string(), code.to_owned());
        }
        // The expected path is independent of the returned codes. Reopening
        // must not replace a prediction with a freshly calculated finding.
        let gateway = format!("result-{step}");
        let destination = fixture["expect"]["path"]
            .as_array()
            .ok_or_else(invalid)?
            .get(path_idx..)
            .ok_or_else(invalid)?
            .windows(2)
            .find(|pair| pair[0] == gateway)
            .and_then(|pair| pair[1].as_str())
            .ok_or_else(invalid)?;
        result = match predicted_exits(choices, step.as_str(), destination)[..] {
            [exit] => LocalId::new(exit).map_err(|_| invalid())?,
            [] => return Err(invalid()),
            _ => tabled(placement, installed, &codes)?,
        };
        observations = Some(codes);
    }
    let output = offer
        .expose
        .as_ref()
        .filter(|output| output.on_exit == result)
        .map(|output| values(reply.pointer(&output.path.0).ok_or_else(invalid)?))
        .transpose()?;
    Ok(Prediction {
        id: step,
        echo: (echo != query).then_some(echo),
        query: Some(query),
        output,
        refusal_code: None,
        result,
        pending,
        observations,
        response: None,
        reminder: None,
        lost_reply: false,
        revision: None,
    })
}
