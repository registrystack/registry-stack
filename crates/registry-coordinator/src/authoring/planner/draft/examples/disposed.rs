// SPDX-License-Identifier: Apache-2.0
//! A predicted BReg disposition and its synthetic receipt. The receipt proves
//! only that the selected immediate Action updated the reviewed record's next
//! revision; it supplies no facts or authority to later steps.
use super::{invalid, restore::values, verify, Choices, Offers, Prediction};
use crate::{
    authoring::planner::{
        disposition::Disposition,
        record_read::{NEXT_EXIT, REVISION},
        InstalledOffer,
    },
    definition::compile_schema,
    CoordinatorError, Result,
};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};

/// Read the integer revision from the earlier record read guarded by
/// `ifUnchanged` on this disposition placement.
pub(super) fn prior_revision(
    choices: &Choices,
    offers: &Offers,
    bindings: &Value,
    placement_id: &str,
    earlier: &[Prediction],
) -> Result<i64> {
    let read_id = bindings[placement_id]["ifUnchanged"]
        .as_str()
        .ok_or_else(invalid)?;
    let read_placement = choices
        .placements
        .iter()
        .find(|p| p.id == read_id)
        .ok_or_else(invalid)?;
    let read = offers
        .get(read_placement.selected())
        .and_then(|offer| offer.record())
        .ok_or_else(invalid)?;
    let revision_field = read.field(REVISION).ok_or_else(invalid)?;
    let prediction = earlier
        .iter()
        .rfind(|step| step.id.as_str() == read_id)
        .ok_or_else(invalid)?;
    let revision = prediction
        .output
        .as_ref()
        .and_then(|fields| fields.get(revision_field))
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    (revision >= 1).then_some(revision).ok_or_else(invalid)
}

impl Prediction {
    /// Whether a comparison sample matches the shape of a disposition offer.
    pub(super) fn disposed_fits(
        &self,
        installed: &InstalledOffer,
        disp: &Disposition,
    ) -> Result<()> {
        self.one_of(&[NEXT_EXIT], Some(installed))?;
        self.only(&["lostReply"])?;
        self.supplies(None)?;
        let action = installed.resolved_action()?;
        let mut names = vec![action.target.as_str()];
        names.extend(disp.fields.keys().map(|key| key.0.as_str()));
        verify(self.query()?, &names, "/query")
    }

    /// Build the synthetic BReg Action receipt for this disposition step after
    /// verifying that the owner's predicted fields match the exact saved input.
    pub(super) fn disposition(
        &self,
        index: usize,
        installed: &InstalledOffer,
        disp: &Disposition,
        request: &Value,
        prior_revision: i64,
    ) -> Result<Value> {
        self.disposed_fits(installed, disp)?;
        let expected = values(&request["input"])?;
        let query = self.query()?;
        if query != &expected {
            let fields = super::differing(query, &expected);
            return Err(CoordinatorError::new(
                "scenario.expectation",
                format!("The prepared disposition differs from the expected disposition in {fields}."),
            )
            .at("example.json", format!("/expect/reads/{index}"))
            .suggest(
                "Check the record, the facts shown to the office and the fixed values that this step sends.",
            ));
        }
        let action = installed.resolved_action()?;
        let next_revision = prior_revision.checked_add(1).ok_or_else(invalid)?;
        let record_id = expected.get(&action.target).ok_or_else(invalid)?;
        let application_id = format!("00000000-0003-4000-8000-{:012}", index + 1);
        let reply = json!({
            "action": action.action_id,
            "applicationId": application_id,
            "results": {
                action.result_key: {
                    "recordId": record_id,
                    "recordType": action.record_type,
                    "revision": next_revision,
                }
            }
        });
        if !compile_schema(&action.output_schema)?.is_valid(&reply) {
            return Err(invalid());
        }
        Ok(reply)
    }

    /// Reopen a disposition prediction from a saved fixture and verify the
    /// recorded receipt matches the exact expected disposition receipt.
    pub(super) fn disposed(
        id: LocalId,
        index: usize,
        fixture: &Value,
        installed: &InstalledOffer,
        disp: &Disposition,
        request: &Value,
        prior_revision: i64,
    ) -> Result<Self> {
        let query = values(&request["input"])?;
        let predicted = Self {
            id,
            query: Some(query),
            result: LocalId::new(NEXT_EXIT).map_err(|_| invalid())?,
            output: None,
            refusal_code: None,
            echo: None,
            pending: None,
            observations: None,
            response: None,
            reminder: None,
            lost_reply: false,
            revision: None,
        };
        let expected_reply =
            predicted.disposition(index, installed, disp, request, prior_revision)?;
        if fixture["replies"][predicted.id.as_str()][0]["value"] != expected_reply {
            return Err(invalid());
        }
        Ok(predicted)
    }
}
