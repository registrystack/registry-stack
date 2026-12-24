// SPDX-License-Identifier: Apache-2.0
//! One record read from a register. It supplies the named facts of that
//! record and has a single way on. It never decides anything.
use super::{record, request::Source, CoordinatorService, InstalledOffer, Offer, Uses, Work};
use crate::{
    authoring::{FieldName, JsonPointer},
    definition::{compile_schema, valid_field_name, RevisionStatuses, MAXIMUM_FIELDS},
    CoordinatorError, Result,
};
use registry_platform_yaml::LocalId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The only way on from a record read, named as in a native call.
pub(super) const NEXT_EXIT: &str = "next";
/// Member of the native request that names the record.
pub(super) const REQUESTED: &str = "recordId";
pub(super) const RECORD_ID: &str = "/data/recordId";
pub(super) const REVISION: &str = "/data/revisionId";
pub(super) const DOMAIN_DATA: &str = "/data/domainData/";

/// Register fields in `data.domainData` that prove a later revision was
/// submitted after a changes-requested decision on this record read.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct RevisionEvidence {
    /// Member of data.domainData that holds the revision's status code.
    pub status_field: FieldName,
    /// Member of data.domainData recording the submitted revision's RFC 3339 time.
    pub submitted_at_field: FieldName,
    /// The register's codes. Without them, submitted, draft and withdrawn apply.
    #[serde(default)]
    pub statuses: RevisionStatuses,
}

impl RevisionEvidence {
    /// The same members as in the native wait binding.
    pub(super) fn describe(&self) -> Value {
        json!({
            "statusField": self.status_field.0,
            "submittedAtField": self.submitted_at_field.0,
            "statuses": self.statuses,
        })
    }
}

#[cfg(feature = "schema")]
fn facts_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let key = generator.subschema_for::<FieldName>();
    let external = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    let value = generator.subschema_for::<JsonPointer>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": {"allOf": [external, key]},
        "additionalProperties": value,
        "minProperties": 2,
        "maxProperties": MAXIMUM_FIELDS
    })
}

/// One record of a register, read by its stable identifier.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct RecordRead {
    /// Route of the record type in the register.
    pub collection: LocalId,
    /// Optional BReg record type identifier. Required when a disposition guards
    /// this read with ifUnchanged so the receipt's recordType is verified.
    #[serde(default)]
    pub record_type: Option<LocalId>,
    /// Where the identifier of the record to read comes from: a field with format uuid.
    pub id_from: Source,
    /// Where the register keeps each field of the produced role. Use
    /// /data/recordId, /data/revisionId and /data/domainData/ with a field name.
    /// The record identifier and its revision are always included. An activity
    /// that uses the record checks every fact before it sends anything. When no
    /// activity uses it, only the reply's form and identifier are checked.
    #[cfg_attr(feature = "schema", schemars(schema_with = "facts_schema"))]
    pub facts: BTreeMap<FieldName, JsonPointer>,
    /// Role of the facts. A closed record of required text fields.
    pub produces: LocalId,
    /// Optional register fields for waiting on a corrected resubmission after a
    /// changes-requested decision on this record read.
    #[serde(default)]
    pub revision: Option<RevisionEvidence>,
    /// What the review service calls this record, for questions that an owner
    /// writes. The identifier and the version are those of the read.
    #[serde(default)]
    pub subject: Option<super::identity::RecordSubject>,
}

fn refused(message: &'static str, action: &'static str, field: &str) -> CoordinatorError {
    CoordinatorError::new("pack.contract", message)
        .at("service.yaml", field)
        .suggest(action)
}

impl RecordRead {
    /// The native path of a fact. The service check proves that it exists.
    pub(super) fn path(&self, field: &str) -> &str {
        self.facts
            .iter()
            .find(|(name, _)| name.0 == field)
            .map_or("", |(_, path)| &path.0)
    }

    /// The fact at a native path.
    pub(super) fn field(&self, path: &str) -> Option<&str> {
        self.facts
            .iter()
            .find(|(_, place)| place.0 == path)
            .map(|(name, _)| name.0.as_str())
    }

    /// The part of the native reply that this service relies on. The register
    /// leaves its values open, so each step that uses a fact checks it.
    pub(super) fn schema(&self, role: &Value) -> Value {
        let mut data = json!({"type":"object","required":["recordId","revisionId","domainData"],
            "properties":{"domainData":{"type":"object","required":[],"properties":{}}}});
        for (name, path) in &self.facts {
            let fact = role["properties"][&name.0].clone();
            match path.0.strip_prefix(DOMAIN_DATA) {
                Some(key) => {
                    data["properties"]["domainData"]["properties"][key] = fact;
                    if let Some(keys) = data["properties"]["domainData"]["required"].as_array_mut()
                    {
                        keys.push(json!(key));
                    }
                }
                None => {
                    data["properties"][path.0.strip_prefix("/data/").unwrap_or_default()] = fact
                }
            }
        }
        if let Some(record_type) = &self.record_type {
            return json!({
                "type": "object",
                "required": ["data", "meta"],
                "properties": {
                    "data": data,
                    "meta": {
                        "type": "object",
                        "required": ["recordTypeId"],
                        "properties": {
                            "recordTypeId": {"const": record_type}
                        }
                    }
                }
            });
        }
        json!({"type":"object","required":["data"],"properties":{"data":data}})
    }
}

impl CoordinatorService {
    /// A record read always has one successor. Refusals and failures stop the run.
    pub(super) fn record_exits(&self, offer: &Offer) -> Result<Vec<String>> {
        let Some((read, _)) = offer
            .record
            .as_ref()
            .zip(self.operations.get(&offer.operation))
            .filter(|(_, op)| {
                op.uses == Uses::ReadRecord
                    && op.action.is_none()
                    && op.path.is_none()
                    && op.response_schema.is_none()
                    && op.completions.is_empty()
                    && offer.kind == Work::Action
                    && offer.query.is_empty()
                    && offer.decision.is_none()
                    && offer.ask().is_none()
                    && offer.classification.is_none()
                    && offer.expose.is_none()
                    && offer.disposition.is_none()
                    && offer.function.is_none()
            })
        else {
            return Err(refused(
                "A record read needs kind action, a record block and an operation that uses breg.read-record/v1.",
                "Declare only the uses and connection of the operation. Remove query, decision, question, review, classification and expose from the activity.",
                "/record",
            ));
        };
        if self.check_field(offer, &read.id_from)?["format"] != "uuid" {
            return Err(refused(
                "The record identifier must come from a field with format uuid.",
                "Set format: uuid on the field that names the record. A register reads a record by its stable identifier.",
                "/record/idFrom",
            ));
        }
        let role = self.role(&read.produces)?;
        record(role, false)?;
        let properties = role["properties"].as_object();
        let required = role["required"].as_array();
        let complete = role["additionalProperties"] == false
            && (1..=MAXIMUM_FIELDS).contains(&read.facts.len())
            && properties.is_some_and(|fields| fields.len() == read.facts.len())
            && required.is_some_and(|keys| keys.len() == read.facts.len())
            && read.facts.keys().all(|name| {
                role["properties"][&name.0]["type"] == "string"
                    && required.is_some_and(|keys| keys.iter().any(|key| key == &name.0))
            });
        if !complete {
            return Err(refused(
                "The facts must match the fields of the produced role.",
                "Produce a closed role whose fields are all required text and give each field one fact.",
                "/record/facts",
            ));
        }
        let paths = read
            .facts
            .values()
            .map(|path| path.0.as_str())
            .collect::<BTreeSet<_>>();
        let known = |path: &&str| {
            matches!(*path, RECORD_ID | REVISION)
                || path.strip_prefix(DOMAIN_DATA).is_some_and(valid_field_name)
        };
        if paths.len() != read.facts.len() || !paths.iter().all(known) {
            return Err(refused(
                "Each fact needs its own field of the record.",
                "Use /data/recordId, /data/revisionId or /data/domainData/ with one field name.",
                "/record/facts",
            ));
        }
        if !paths.contains(RECORD_ID) || !paths.contains(REVISION) {
            return Err(refused(
                "The facts need the stable identifier and the revision of the record.",
                "Add one fact at /data/recordId and one at /data/revisionId, so that later work can name the exact version it relies on.",
                "/record/facts",
            ));
        }
        if let Some(revision) = &read.revision {
            if revision.status_field == revision.submitted_at_field {
                return Err(refused(
                    "The submission time and status must come from different register fields.",
                    "Choose the field that records when this revision was submitted.",
                    "/record/revision/submittedAtField",
                ));
            }
            if !revision.statuses.distinct() {
                return Err(refused(
                    "Each revision state needs its own register code.",
                    "Give submitted, draft and withdrawn different codes, or omit a state the register does not have.",
                    "/record/revision/statuses",
                ));
            }
            let submitted_path = format!("{DOMAIN_DATA}{}", revision.submitted_at_field.0);
            if paths.contains(submitted_path.as_str()) {
                return Err(refused(
                    "Keep the submission time in record.revision.submittedAtField rather than in record.facts.",
                    "Remove the submission time from record.facts; the correction wait checks it against the decision time.",
                    "/record/revision/submittedAtField",
                ));
            }
            let status_path = format!("{DOMAIN_DATA}{}", revision.status_field.0);
            if let Some(fact) = read.field(&status_path) {
                if !compile_schema(&role["properties"][fact])?
                    .is_valid(&json!(revision.statuses.submitted))
                {
                    return Err(refused(
                        "The status fact must accept the code of a submitted revision.",
                        "Allow the submitted code on the role field mapped to statusField, or choose the register's lifecycle field.",
                        "/record/revision/statusField",
                    ));
                }
            }
        }
        self.check_read_identity(read)?;
        Ok(vec![NEXT_EXIT.to_owned()])
    }
}

impl InstalledOffer<'_> {
    pub(super) fn record(&self) -> Option<&RecordRead> {
        self.work.record.as_ref()
    }

    /// The facts as the owner reads them, next to their place in the register.
    pub(super) fn describe_facts(&self, read: &RecordRead) -> Value {
        let role = self.service.types[&read.produces].0.as_value();
        let titled = |mut row: Value, schema: &Value| {
            if let Some(title) = schema["title"].as_str() {
                row["label"] = json!(title);
            }
            row
        };
        let fields = read
            .facts
            .iter()
            .map(|(name, path)| {
                titled(
                    json!({"name":name.0,"path":path.0}),
                    &role["properties"][&name.0],
                )
            })
            .collect::<Vec<_>>();
        titled(json!({"role":read.produces,"fields":fields}), role)
    }
}
