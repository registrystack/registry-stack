// SPDX-License-Identifier: Apache-2.0
//! A predicted service function call and its synthetic HTTP response. A
//! post-disposition call forwards only the three posted-disposition references.
//! An order sends its declared fields. An accepted receipt proves only that the
//! function returned a matching receipt for that exact request.
use super::{
    invalid,
    located::{listed, member},
    restore::values,
    verify, wrong, Choices, Offers, Prediction, Values,
};
use crate::{
    authoring::planner::{
        record_read::NEXT_EXIT,
        service_function::{ServiceFunction, REFUSED_EXIT},
    },
    definition::compile_schema,
    CoordinatorError, Result,
};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};

/// Read the author-predicted posted disposition reference (`recordId` and
/// decimal successor `revision`) directly from the preceding disposition's
/// actual recorded receipt in `replies`, while still requiring the receipt's
/// system-owned `applicationId` to be present.
pub(super) fn expected_reference(
    choices: &Choices,
    offers: &Offers,
    bindings: &Value,
    placement_id: &str,
    replies: &Value,
) -> Result<Values> {
    let disp_id = bindings[placement_id]["input"]["fields"]["applicationId"]["step"]
        .as_str()
        .ok_or_else(invalid)?;
    let disp_placement = choices
        .placements
        .iter()
        .find(|p| p.id == disp_id)
        .ok_or_else(invalid)?;
    let disp_offer = offers.get(disp_placement.selected()).ok_or_else(invalid)?;
    let action = disp_offer.resolved_action()?;
    let receipt = &replies[disp_id][0]["value"];
    let result = &receipt["results"][&action.result_key];
    let record_id = result["recordId"].as_str().ok_or_else(invalid)?.to_owned();
    let revision = result["revision"]
        .as_i64()
        .filter(|&n| n >= 1)
        .ok_or_else(invalid)?
        .to_string();
    receipt["applicationId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(invalid)?;
    Ok(Values::from([
        ("recordId".to_owned(), record_id),
        ("revision".to_owned(), revision),
    ]))
}

/// A receipt that repeats a request field must repeat its value.
fn returns(output: &Values, request: &Values) -> Result<()> {
    let mut differs = output
        .iter()
        .filter(|(name, value)| request.get(*name).is_some_and(|sent| sent != *value));
    match differs.next() {
        None => Ok(()),
        Some((name, _)) => Err(wrong(
            format!("/output/{name}"),
            format!("The receipt repeats {name} with a value that was not sent."),
            "Give the receipt the same value as the request.",
        )),
    }
}

impl Prediction {
    /// Structural shape check for a service function prediction, independent of
    /// comparing the predicted request with the one the procedure prepares.
    fn called_shape(&self, func: &ServiceFunction) -> Result<()> {
        let refusals = func.refusals();
        let results = [NEXT_EXIT, REFUSED_EXIT];
        self.one_of(&results[..1 + usize::from(!refusals.is_empty())], None)?;
        verify(self.query()?, &func.sent_fields(), "/query")?;
        if self.result.as_str() == NEXT_EXIT {
            self.only(&["lostReply"])?;
            self.supplies(Some(&func.receipt_fields()))?;
            if !compile_schema(&func.receipt_schema())?.is_valid(&json!(self.output)) {
                return Err(wrong(
                    "/output",
                    "The service could not return this receipt.",
                    "Give each field of the receipt a value that the service allows.",
                ));
            }
            return Ok(());
        }
        self.only(&["refusalCode"])?;
        self.supplies(None)?;
        let code = self.refusal_code.as_deref();
        if !refusals
            .iter()
            .any(|allowed| Some(allowed.as_str()) == code)
        {
            return Err(wrong(
                "/refusalCode",
                "The service declares no such refusal.",
                format!(
                    "Set {} to one of {}.",
                    member("refusalCode"),
                    listed(refusals.iter().map(|c| c.as_str()))
                ),
            ));
        }
        Ok(())
    }

    /// Whether a comparison sample matches the shape of a service function offer.
    pub(super) fn called_fits(&self, func: &ServiceFunction) -> Result<()> {
        self.called_shape(func)?;
        if let Some(output) = &self.output {
            returns(output, self.query()?)?;
        }
        Ok(())
    }

    /// Build the synthetic `response` reply list for a service function call
    /// after verifying the predicted request and receipt.
    pub(super) fn service_function(
        &self,
        index: usize,
        func: &ServiceFunction,
        expected: &Values,
    ) -> Result<Value> {
        self.called_shape(func)?;
        let query = self.query()?;
        if query != expected {
            let (message, action) = if func.after().is_some() {
                (
                    "The prepared function request differs from the expected posted disposition reference.",
                    "Check the record and its revision. Both come from the receipt of the step before.",
                )
            } else {
                (
                    "The prepared order differs from the expected order.",
                    "Check each predicted request field against the source chosen for this activity.",
                )
            };
            let fields = super::differing(query, expected);
            return Err(CoordinatorError::new(
                "scenario.expectation",
                format!("{message} They differ in {fields}."),
            )
            .at("example.json", format!("/expect/reads/{index}"))
            .suggest(action));
        }
        match self.result.as_str() {
            NEXT_EXIT => {
                let output = self.output.as_ref().ok_or_else(invalid)?;
                returns(output, expected)?;
                let mut body = expected.clone();
                body.extend(output.clone());
                Ok(json!([{
                    "type": "response",
                    "value": {
                        "status": 200,
                        "body": body,
                    }
                }]))
            }
            REFUSED_EXIT => {
                let code = self.refusal_code.as_deref().ok_or_else(invalid)?;
                Ok(json!([{
                    "type": "response",
                    "value": {
                        "status": 409,
                        "body": {
                            "type": format!("https://example.invalid/problems/{code}"),
                            "title": "Function refused",
                            "code": code,
                            "detail": "Synthetic function problem.",
                            "traceId": "trace-0001",
                            "status": 409,
                            "outcomeUnknown": false,
                        }
                    }
                }]))
            }
            _ => Err(invalid()),
        }
    }

    /// Reopen a service function prediction from a saved fixture and verify the
    /// recorded response reply matches the exact expected response.
    pub(super) fn called(
        id: LocalId,
        index: usize,
        fixture: &Value,
        func: &ServiceFunction,
        expected: &Values,
    ) -> Result<Self> {
        let reply = &fixture["replies"][id.as_str()][0];
        if reply["type"] != "response" {
            return Err(invalid());
        }
        let value = &reply["value"];
        let predicted = match value["status"].as_u64() {
            Some(200) => Self {
                id,
                query: Some(expected.clone()),
                result: LocalId::new(NEXT_EXIT).map_err(|_| invalid())?,
                output: Some({
                    let kept = func.receipt_fields();
                    let mut body = values(&value["body"])?;
                    body.retain(|name, _| kept.contains(&name.as_str()));
                    body
                }),
                refusal_code: None,
                echo: None,
                pending: None,
                observations: None,
                response: None,
                reminder: None,
                lost_reply: false,
                revision: None,
            },
            Some(409) => {
                let code = value["body"]["code"]
                    .as_str()
                    .ok_or_else(invalid)?
                    .to_owned();
                Self {
                    id,
                    query: Some(expected.clone()),
                    result: LocalId::new(REFUSED_EXIT).map_err(|_| invalid())?,
                    output: None,
                    refusal_code: Some(code),
                    echo: None,
                    pending: None,
                    observations: None,
                    response: None,
                    reminder: None,
                    lost_reply: false,
                    revision: None,
                }
            }
            _ => return Err(invalid()),
        };
        let expected_reply = predicted.service_function(index, func, expected)?;
        if fixture["replies"][predicted.id.as_str()] != expected_reply {
            return Err(invalid());
        }
        Ok(predicted)
    }
}
