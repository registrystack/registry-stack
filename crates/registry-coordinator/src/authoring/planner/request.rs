// SPDX-License-Identifier: Apache-2.0
//! Project just the declared fields. The same selection drives the review and
//! the native GET input, with no request values or deployment target in either.
use super::{
    disposition::DispositionValue,
    invalid,
    record_read::{RecordRead, REQUESTED},
    service_function::{ServiceFunction, RECEIPT_LABELS},
    CoordinatorService, InstalledOffer, Offer, Outputs,
};
use crate::{
    authoring::FieldName,
    definition::{valid_pointer, Fields, Member, Reference},
    Result,
};
use registry_platform_yaml::LocalId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Source {
    /// Input slot of this activity.
    pub(super) slot: LocalId,
    /// Required top-level string field of the slot's role.
    pub(super) field: FieldName,
}

#[cfg(feature = "schema")]
pub(super) fn query_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let key = generator.subschema_for::<FieldName>();
    let external = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    let value = generator.subschema_for::<Source>();
    schemars::json_schema!({
        "type":"object", "propertyNames":{"allOf":[external,key]}, "additionalProperties":value,
        "minProperties":1, "maxProperties":16
    })
}

pub(super) fn check_path(path: &str) -> Result<()> {
    if path.split('/').any(|segment| {
        matches!(segment, "" | "." | "..")
            || !segment
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    }) {
        return Err(invalid("Set one fixed relative read path using letters, numbers, dots, hyphens or underscores in each segment."));
    }
    Ok(())
}

impl CoordinatorService {
    // A role can be supplied by any producer exposing it. Prove the longest
    // reference fits before advertising a usable result in the library.
    pub(super) fn check_query_paths(&self) -> Result<()> {
        let mut producers = BTreeMap::<_, Vec<_>>::new();
        for offer in self.offers.values() {
            for output in offer.supplies() {
                producers.entry(output.produces).or_default().push(offer);
            }
        }
        for offer in self.offers.values() {
            let disposed: Vec<Source> = offer
                .disposition
                .iter()
                .flat_map(|disp| {
                    std::iter::once(Source {
                        slot: disp.record.clone(),
                        field: disp.id_field.clone(),
                    })
                    .chain(disp.fields.values().filter_map(
                        |value| match value {
                            super::disposition::DispositionValue::Fact(field) => Some(Source {
                                slot: disp.record.clone(),
                                field: field.clone(),
                            }),
                            super::disposition::DispositionValue::Literal(_) => None,
                        },
                    ))
                })
                .collect();
            let ask = offer.ask();
            let asked = ask.iter().flat_map(|ask| ask.sources());
            let read = offer.record.iter().map(|read| &read.id_from);
            let ordered = offer
                .function
                .iter()
                .flat_map(|func| func.request().into_iter().flat_map(BTreeMap::values));
            for source in offer
                .query
                .values()
                .chain(asked)
                .chain(read)
                .chain(ordered)
                .chain(disposed.iter())
            {
                let role = &offer.inputs[&source.slot];
                if producers.get(role).into_iter().flatten().any(|producer| {
                    producer.supplied_path(&source.field.0).chars().count()
                        > crate::definition::MAXIMUM_PATH_CHARS
                }) {
                    return Err(invalid(
                        "Shorten the exposed field path to fit a request reference.",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn check_query(&self, offer: &Offer) -> Result<()> {
        self.check_fields(offer, &offer.query)
    }

    pub(super) fn check_fields(
        &self,
        offer: &Offer,
        fields: &BTreeMap<FieldName, Source>,
    ) -> Result<()> {
        if !(1..=16).contains(&fields.len()) {
            return Err(invalid(
                "Project one to sixteen parameters for this activity.",
            ));
        }
        let mut selected = BTreeSet::new();
        for source in fields.values() {
            self.check_field(offer, source)?;
            if !selected.insert((&offer.inputs[&source.slot], &source.field)) {
                return Err(invalid("Select each query field once from the required string fields of an input role."));
            }
        }
        Ok(())
    }

    pub(super) fn check_field(&self, offer: &Offer, source: &Source) -> Result<&Value> {
        let role = offer
            .inputs
            .get(&source.slot)
            .ok_or_else(|| invalid("Select query fields from this activity's input slots."))?;
        let schema = self.role(role)?;
        let field = &source.field.0;
        if schema["properties"][field]["type"] != "string"
            || !schema["required"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k == field))
        {
            return Err(invalid(
                "Select each query field once from the required string fields of an input role.",
            ));
        }
        Ok(&schema["properties"][field])
    }
}

impl InstalledOffer<'_> {
    pub(super) fn request_fields(&self) -> impl Iterator<Item = (&str, &LocalId, &str)> {
        let query = self.work.query.iter();
        let ordered = self
            .service_function()
            .into_iter()
            .filter_map(|func| func.request())
            .flatten();
        let read = self.record().map(|read| (REQUESTED, &read.id_from));
        query
            .chain(ordered)
            .map(|(key, source)| (key.0.as_str(), source))
            .chain(read)
            .map(|(key, source)| {
                (
                    key,
                    &self.work.inputs[&source.slot],
                    source.field.0.as_str(),
                )
            })
    }

    /// The words of the service for each value that a person confirms before
    /// this activity sends it. A field without a title has none.
    pub(super) fn sent_labels(&self) -> Result<BTreeMap<String, String>> {
        if self.after().is_some() {
            return Ok(BTreeMap::from(
                RECEIPT_LABELS.map(|(name, label)| (name.to_owned(), label.to_owned())),
            ));
        }
        let ask = self.ask();
        let shown = ask
            .iter()
            .flat_map(|ask| ask.show)
            .map(|(name, source)| (name.0.as_str(), &source.slot, &source.field));
        let sources = self
            .work
            .query
            .iter()
            .chain(
                self.service_function()
                    .into_iter()
                    .filter_map(ServiceFunction::request)
                    .flatten(),
            )
            .map(|(name, source)| (name.0.as_str(), &source.slot, &source.field));
        let read = self
            .record()
            .map(|read| (REQUESTED, &read.id_from.slot, &read.id_from.field));
        let action = match self.disposition() {
            Some(_) => Some(self.resolved_action()?),
            None => None,
        };
        let disposed = self.disposition().into_iter().flat_map(|disp| {
            let facts = disp.fields.iter().filter_map(|(name, value)| match value {
                DispositionValue::Fact(field) => Some((name.0.as_str(), &disp.record, field)),
                DispositionValue::Literal(_) => None,
            });
            let target = action.as_ref().map(|action| action.target.as_str());
            facts.chain(target.map(|name| (name, &disp.record, &disp.id_field)))
        });
        let mut labels = BTreeMap::new();
        for (name, slot, field) in shown.chain(sources).chain(read).chain(disposed) {
            let schema = self.contract(self.inputs[slot])?;
            let own = self.work.own.as_ref().and_then(|own| own.title(name));
            if let Some(title) = own.or(schema["properties"][&field.0]["title"].as_str()) {
                labels.insert(name.to_owned(), title.to_owned());
            }
        }
        for (name, result) in ask.iter().flat_map(|ask| ask.results_of()) {
            labels.insert(name.0.clone(), super::question::result_label(result));
        }
        Ok(labels)
    }

    /// Each request parameter with the input field that supplies it.
    pub(super) fn request_rows(&self) -> Vec<Value> {
        self.request_fields()
            .map(
                |(parameter, role, field)| json!({"parameter":parameter,"role":role,"field":field}),
            )
            .collect()
    }

    pub(super) fn request(&self) -> Value {
        let query = self.request_rows();
        match self.record() {
            Some(read) => {
                let mut value = json!({"collection":read.collection,"query":query,
                    "supplies":self.describe_facts(read)});
                if let Some(revision) = &read.revision {
                    value["revision"] = revision.describe();
                }
                value
            }
            None => json!({"path":self.read().path, "query":query}),
        }
    }

    // Bind to the actual producing visit, never to a same-named field from
    // another branch or the parent of an exposed result.
    pub(super) fn reference(
        &self,
        source: &Source,
        inputs: &BTreeMap<&str, &str>,
        outputs: &Outputs<'_>,
    ) -> Result<Reference> {
        let visit = inputs[source.slot.as_str()];
        let field = &source.field.0;
        if visit == "start" {
            return Ok(Reference::Input {
                path: Some(format!("/{field}")),
            });
        }
        let (step, producer) = outputs
            .get(visit)
            .ok_or_else(|| invalid("Select an output available on this result."))?;
        let path = producer.supplied_path(field);
        if !valid_pointer(&path) {
            return Err(invalid(
                "Shorten the exposed field path to fit a request reference.",
            ));
        }
        Ok(Reference::Step {
            step: step.clone(),
            path: Some(path),
        })
    }

    pub(super) fn mapping(
        &self,
        inputs: &BTreeMap<&str, &str>,
        outputs: &Outputs<'_>,
    ) -> Result<Fields> {
        let literal = |value| Member::Reference(Reference::Literal { value });
        let fields = |fields| Fields {
            kind: Default::default(),
            fields,
        };
        if let Some(RecordRead {
            collection,
            id_from,
            ..
        }) = self.record()
        {
            let id = Member::Reference(self.reference(id_from, inputs, outputs)?);
            return Ok(fields(BTreeMap::from([
                ("collection".to_owned(), literal(json!(collection))),
                (REQUESTED.to_owned(), id),
            ])));
        }
        let selected = |sources: &BTreeMap<FieldName, Source>| {
            sources
                .iter()
                .map(|(name, source)| {
                    let reference = self.reference(source, inputs, outputs)?;
                    Ok((name.0.clone(), Member::Reference(reference)))
                })
                .collect::<Result<BTreeMap<_, _>>>()
        };
        if let Some(request) = self.service_function().and_then(ServiceFunction::request) {
            return Ok(fields(selected(request)?));
        }
        let query = selected(&self.work.query)?;
        Ok(fields(BTreeMap::from([
            ("path".to_owned(), literal(json!(self.read().path))),
            ("query".to_owned(), Member::Fields(fields(query))),
        ])))
    }
}
