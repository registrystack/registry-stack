// SPDX-License-Identifier: Apache-2.0
//! Shared examples have no local event or destinations. Verify every
//! projected field and every returned observation against the pinned offer.
use super::{
    check_reads, invalid, require_rows, InstalledOffer, Offers, Placement, Prediction, PENDING_EXIT,
};
use crate::{definition::compile_schema, Result};
use jsonschema::JSONSchema;
use serde_json::json;
use std::collections::BTreeMap;

struct Contract {
    fields: BTreeMap<String, JSONSchema>,
    response: JSONSchema,
}

impl Contract {
    fn compile(installed: &InstalledOffer) -> Result<Self> {
        let mut fields = BTreeMap::new();
        for (parameter, role, field) in installed.request_fields() {
            let schema = &installed.service.role(role)?["properties"][field];
            fields.insert(parameter.to_owned(), compile_schema(schema)?);
        }
        let response = installed
            .read()
            .response_schema
            .as_ref()
            .ok_or_else(invalid)?;
        Ok(Self {
            fields,
            response: compile_schema(response.0.as_value())?,
        })
    }

    fn check(
        &self,
        read: &Prediction,
        placement: &Placement,
        installed: &InstalledOffer,
    ) -> Result<()> {
        let mut reply = read.reply(placement, installed)?;
        let query = read.query()?;
        if !installed.correlates()
            || read.echo.as_ref().is_some_and(|echo| echo != query)
            || self
                .fields
                .iter()
                .any(|(parameter, schema)| !schema.is_valid(&json!(query[parameter])))
        {
            return Err(invalid());
        }
        let timed_out = read.result.as_str() == PENDING_EXIT;
        if timed_out || read.pending.unwrap_or(0) > 0 {
            let pending = Prediction::pending_reply(&reply, installed)?;
            if !self.response.is_valid(&pending) {
                return Err(invalid());
            }
        }
        if !timed_out {
            read.settle(&mut reply, installed)?;
            if !self.response.is_valid(&reply) {
                return Err(invalid());
            }
        }
        if let Some(codes) = &read.observations {
            let table = installed.work.classification.as_ref().ok_or_else(invalid)?;
            let meanings = super::meanings(table, codes)?;
            if !table
                .effective(placement.rule.as_deref())?
                .iter()
                .any(|row| row.when == meanings && row.finding == read.result)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

pub(in crate::authoring::planner::draft) fn check_shared_samples(
    samples: &[Vec<Prediction>],
    placements: &[Placement],
    offers: &Offers,
) -> Result<()> {
    // Compile each service operation once, even across repeated uses.
    let mut contracts = BTreeMap::new();
    for placement in placements {
        if let std::collections::btree_map::Entry::Vacant(slot) = contracts.entry(&placement.offer)
        {
            slot.insert(Contract::compile(
                offers.get(&placement.offer).ok_or_else(invalid)?,
            )?);
        }
    }
    for reads in samples {
        check_reads(reads)?;
        let mut boundary = BTreeMap::new();
        for (index, read) in reads.iter().enumerate() {
            let placement = placements
                .iter()
                .find(|p| p.id == read.id.as_str())
                .ok_or_else(invalid)?;
            let installed = &offers[&placement.offer];
            contracts[&placement.offer].check(read, placement, installed)?;
            for (parameter, role, field) in installed.request_fields() {
                let source = placement
                    .sources
                    .iter()
                    .flatten()
                    .find(|s| s.role == *role)
                    .ok_or_else(invalid)?;
                let value = &read.query()?[parameter];
                if source.from == "start" {
                    if boundary
                        .insert((role, field), value)
                        .is_some_and(|prior| prior != value)
                    {
                        return Err(invalid());
                    }
                } else if reads[..index]
                    .iter()
                    .find(|r| r.id.as_str() == source.from)
                    .and_then(|r| r.output.as_ref())
                    .and_then(|output| output.get(field))
                    != Some(value)
                {
                    return Err(invalid());
                }
            }
        }
    }
    require_rows(placements, offers, samples.iter().flatten())
}
