// SPDX-License-Identifier: Apache-2.0
//! A single review may display an approved subset of one complete observation.
//! Ancestor keys, revisions and snapshot evidence stay in the protected proof.
use super::*;
use registry_flow_core::nested::{project, projection_shape};

pub(super) fn sources(
    ctx: &Context<'_>,
    fields: &BTreeMap<String, (String, String)>,
) -> Result<BTreeMap<String, Field>> {
    let mut sources = BTreeMap::new();
    for (name, target) in &ctx.operation.inputs {
        if target.kind != Type::Collection {
            continue;
        }
        // The author shows this list without naming its origin.
        let Some(origin) = ctx.operation.origins.get(name) else {
            continue;
        };
        let (step, key) = fields.get(name).ok_or(Error::Incompatible)?;
        let producer = if step == "start" && ctx.plan.callable(&ctx.process.id).is_some() {
            // A callable has no local read. The checked origin and the
            // authenticated ancestor proof identify the same selection.
            let provider = origin.provider.as_ref().ok_or(Error::Incompatible)?;
            let operation = origin.operation.as_ref().ok_or(Error::Incompatible)?;
            ctx.plan
                .contracts
                .values()
                .find(|c| &c.provider == provider)
                .and_then(|c| c.operations.get(operation.as_str()))
                .and_then(|ops| ops.iter().find(|o| o.settings == origin.settings))
        } else {
            ctx.process
                .steps
                .get(step)
                .and_then(|s| ctx.plan.operation(s))
        }
        .ok_or(Error::Incompatible)?;
        let full = producer
            .outputs
            .get(&origin.field)
            .ok_or(Error::Incompatible)?;
        if ctx.plan.composition.is_none()
            || producer.activity != Activity::ReadRecord
            || producer
                .native
                .as_ref()
                .is_none_or(|pin| pin.record_type.is_none())
            || (step != "start" && key != &origin.field)
            || full.basis != Basis::Confirmed
            || projection_shape(full, target, name).is_err()
        {
            return Err(Error::Incompatible);
        }
        sources.insert(name.clone(), full.clone());
    }
    Ok(sources)
}

pub(super) fn matches_projection(
    full: &Field,
    recipient: &Field,
    proof: &Value,
    key: &str,
    shown: Option<&Value>,
) -> Result<()> {
    let raw = proof["output"].get(key).ok_or(Error::Invalid)?;
    let rows = raw.as_array().ok_or(Error::Invalid)?;
    let id = full.identity.as_deref().ok_or(Error::Invalid)?;
    let evidence = &proof["evidence"];
    let members = evidence["members"].as_array().ok_or(Error::Invalid)?;
    require(
        evidence["snapshot"].as_str().is_some_and(|s| !s.is_empty())
            && evidence["pages"].as_u64().is_some_and(|v| v > 0)
            && evidence["bytes"].as_u64().is_some_and(|v| v > 0)
            && evidence["projectionDigest"] == json!(digest(raw)?)
            && members.len() == rows.len()
            && members.iter().zip(rows).all(|(m, row)| {
                m["recordId"] == row[id] && m["revision"].as_u64().is_some_and(|v| v > 0)
            }),
    )?;
    let approved = project(full, Some(raw), recipient, key)
        .map_err(|_invalid_display_projection| Error::Invalid)?
        .ok_or(Error::Invalid)?;
    require(shown == Some(&approved.value))
}
