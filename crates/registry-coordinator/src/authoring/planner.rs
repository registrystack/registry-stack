// SPDX-License-Identifier: Apache-2.0
//! Offline discovery before a procedure exists. A proposed route is ephemeral.
//! This checks prerequisites, never a grant, a live response or an executable project.
use super::{procedure::packs, AuthoredMapping, BoundedU32, JsonPointer, Member, Schema};
use crate::{definition, CoordinatorError, Result};
use registry_platform_yaml::{DisplayText, ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

mod classification;
mod disposition;
mod draft;
pub(crate) use draft::{owner_pointer, Identifiers};
pub(super) use draft::{Authoring, DRAFT_FORMAT};
mod event;
mod identity;
pub(crate) mod installation_check;
mod lines;
mod question;
mod record_read;
mod releases;
mod request;
mod service_function;
mod suppliers;

const PENDING_EXIT: &str = "pending-at-limit";

pub(super) fn valid_line(text: &DisplayText) -> bool {
    text.len() <= 512
        && !text.chars().any(char::is_control)
        && !text
            .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .is_empty()
}

/// A type and the installed pack that declares it. Two packs can use one name.
type Fact<'a> = (&'a str, &'a LocalId);

#[derive(Clone)]
struct InstalledOffer<'a> {
    alias: &'a String,
    id: &'a LocalId,
    work: &'a Offer,
    exits: Vec<String>,
    service: &'a CoordinatorService,
    /// The fact that fills each slot. A pack activity takes only its own pack's.
    inputs: BTreeMap<&'a LocalId, Fact<'a>>,
    services: &'a BTreeMap<String, CoordinatorService>,
    /// The offices that answer questions of this procedure's owner. Only a
    /// step that the owner wrote can take a fact from one of their answers.
    asked: Option<&'a BTreeMap<String, CoordinatorService>>,
}

impl<'a> InstalledOffer<'a> {
    /// The facts this activity needs, each named once.
    fn facts(&self) -> BTreeSet<Fact<'a>> {
        self.inputs.values().copied().collect()
    }

    /// The contract of a fact, from the pack that supplies it.
    fn contract(&self, (pack, role): Fact) -> Result<&'a Value> {
        self.services
            .get(pack)
            .or_else(|| self.asked?.get(pack))
            .ok_or_else(|| invalid("Install the service that supplies this input."))?
            .role(role)
    }

    /// Name the pack in a row about a fact, unless it is the activity's own.
    fn in_pack(&self, (pack, _): Fact, mut row: Value) -> Value {
        if pack != self.alias {
            row["pack"] = json!(pack);
        }
        row
    }

    /// One name for a fact in a list. No identifier contains a dot.
    fn fact_name(&self, (pack, role): Fact) -> String {
        if pack == self.alias {
            role.to_string()
        } else {
            format!("{pack}.{role}")
        }
    }
}

impl InstalledOffer<'_> {
    fn read(&self) -> &Read {
        &self.service.operations[&self.work.operation]
    }

    fn observation(&self) -> Option<&Observation> {
        self.read().completions.values().next()
    }

    /// Completion that settles this activity after its first call.
    fn completion(&self) -> Option<&str> {
        self.ask().map(|_| question::COMPLETION).or_else(|| {
            let (name, _) = self.read().completions.first_key_value()?;
            Some(name.as_str())
        })
    }

    /// Where a read selects its result. A request to an office has declared results instead.
    fn decision(&self) -> &str {
        self.work.decision.as_ref().map_or("", |path| &path.0)
    }

    /// Results that lead to a choice. Record reads, dispositions and service
    /// functions do not branch through a result gateway.
    fn chooses(&self) -> bool {
        self.record().is_none() && self.disposition().is_none() && self.service_function().is_none()
    }

    /// Native step that holds the exposed output of one visit.
    fn output_step(&self, visit: &str) -> String {
        match self.ask() {
            Some(_) => format!("wait-{visit}"),
            None => visit.to_owned(),
        }
    }
}

pub(super) const SERVICE_VERSION: &str = "id.registrystack.org/formats/coordinator/service/v1";

/// Prepared product starts and activities from one reviewed installation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct CoordinatorService {
    // Attached only after verifying the pinned manifest and its members.
    #[serde(skip)]
    pub(super) release: Option<packs::ReleasePin>,
    // Only the verified release manifest supplies the entry file name.
    #[serde(skip)]
    pub(super) entry_file: String,
    // Verified non-entry member bytes from pack.yaml, keyed by member file name.
    #[serde(skip)]
    pub(super) members: BTreeMap<String, Vec<u8>>,
    /// Generated BReg action and event contracts shipped as verified members of this release.
    #[serde(default)]
    contracts: BTreeMap<LocalId, disposition::ContractImport>,
    /// Named information roles. A role is local to its installed service.
    pub(super) types: BTreeMap<LocalId, Schema>,
    /// Product events that can supply a complete start input.
    #[serde(default)]
    starts: BTreeMap<LocalId, Start>,
    /// Operations named by this service's offers.
    #[serde(default)]
    operations: BTreeMap<LocalId, Read>,
    /// Independent choices without procedure routes or destinations.
    #[serde(default)]
    offers: BTreeMap<LocalId, Offer>,
}

// Discovery describes what a provider offers. Execution bindings, including
// any interpretation function, belong to a separately checked workflow.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum Uses {
    #[serde(rename = "external.get/v1")]
    ExternalGet,
    /// Ask an office under a reviewed policy for an answer or a decision.
    /// Coordinator grants no approval itself.
    #[serde(rename = "casework.submit-review-request/v1")]
    SubmitReviewRequest,
    /// Read one record of a register by its stable identifier.
    #[serde(rename = "breg.read-record/v1")]
    ReadRecord,
    /// Invoke one pinned immediate BReg Action after an office approval decision.
    #[serde(rename = "breg.invoke-action/v1")]
    InvokeAction,
    /// Invoke one named service function, to order work or after a reviewed
    /// BReg disposition.
    #[serde(rename = "service.invoke-function/v1")]
    InvokeServiceFunction,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
enum ObservationKind {
    BoundedPoll,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Observation {
    #[serde(rename = "type")]
    kind: ObservationKind,
    /// Minimum interval between checks in seconds.
    interval_seconds:
        BoundedU32<{ crate::operations::MINIMUM_OBSERVATION_INTERVAL_SECONDS }, 86_400>,
    /// Observation that requires another read until the owner's limit.
    pending_result: LocalId,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Read {
    uses: Uses,
    /// Logical source or review service. Carries no credentials.
    connection: LocalId,
    /// Pinned immediate BReg Action from a contract declared in this service.
    #[serde(default)]
    action: Option<disposition::ActionSelection>,
    /// Named service function bound by the operator-managed function connection.
    #[serde(default)]
    service_function: Option<LocalId>,
    /// Fixed relative path of a read on the named connection.
    path: Option<ExternalId>,
    /// Response selecting a result on a branch.
    response_schema: Option<Schema>,
    /// Observation contract for a report check.
    #[serde(default)]
    completions: BTreeMap<LocalId, Observation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Start {
    /// Name of the transition in the owner's language.
    label: DisplayText,
    /// Logical producer binding, verified separately for each deployment.
    source: LocalId,
    /// Exact type in the product event.
    event_type: ExternalId,
    /// URI of the event's data contract.
    data_schema: ExternalId,
    /// Product envelope before projection.
    event: Schema,
    /// The fields passed to the workflow, selected from the event.
    input: AuthoredMapping,
    /// Required role of the mapped workflow input.
    produces: LocalId,
    /// The record that the event is about, with its version. An owner's
    /// question needs it when no record read supplies one.
    #[serde(default)]
    subject: Option<identity::RecordSubject>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum Work {
    Action,
    CheckReport,
    AskForAnswer,
    AskForDecision,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Offer {
    /// What the owner chooses.
    label: DisplayText,
    /// The work this provider supports.
    kind: Work,
    /// Each input slot names a role from types.
    inputs: BTreeMap<LocalId, LocalId>,
    /// Only these required string fields enter a read's query. Keys are parameter names.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "request::query_schema"))]
    query: BTreeMap<super::FieldName, request::Source>,
    /// An operation declared in this service.
    operation: LocalId,
    /// Required field of a read whose finite values name the possible exits.
    decision: Option<JsonPointer>,
    /// What an officer is asked, for work of kind ask-for-answer.
    question: Option<question::Question>,
    /// What an officer decides, for work of kind ask-for-decision.
    review: Option<question::Review>,
    /// Translate a settled provider reply into findings before choosing a route.
    classification: Option<classification::Classification>,
    /// Optional named result, available only along the specified exit.
    expose: Option<Exposure>,
    /// The record that an action reads from a register and the facts it supplies.
    record: Option<record_read::RecordRead>,
    /// A reviewed BReg disposition recorded after the declared approval decision.
    disposition: Option<disposition::Disposition>,
    /// An institutional service function that orders work from named inputs or
    /// follows a reviewed disposition.
    function: Option<service_function::ServiceFunction>,
    /// A question that the owner of the procedure wrote. No service has one.
    #[serde(skip)]
    own: Option<question::Own>,
}

/// A role that an activity supplies to later work, and the exits that do so.
struct Supply<'a> {
    on_exits: Vec<&'a str>,
    produces: &'a LocalId,
}

impl Supply<'_> {
    fn on(&self, exit: &str) -> bool {
        self.on_exits.contains(&exit)
    }
}

impl Offer {
    /// Everything this activity supplies. The activity of a service supplies
    /// at most one role on one exit. An owner's question supplies its answer
    /// and its reason, each after every result that has one.
    fn supplies(&self) -> Vec<Supply<'_>> {
        if let Some(own) = &self.own {
            return own.supplies();
        }
        let next = |produces| Supply {
            on_exits: vec![record_read::NEXT_EXIT],
            produces,
        };
        let read = self.record.as_ref().map(|read| &read.produces);
        let receipt = self.function.as_ref().and_then(|func| func.receipt());
        if let Some(produces) = read.or(receipt) {
            return vec![next(produces)];
        }
        let exposed = self.expose.iter();
        exposed
            .map(|expose| Supply {
                on_exits: vec![expose.on_exit.as_str()],
                produces: &expose.produces,
            })
            .collect()
    }

    /// Where the output of this activity holds a field of the role it supplies.
    fn supplied_path(&self, field: &str) -> String {
        if self.own.is_some() {
            return question::Own::supplied_path(field);
        }
        match (&self.record, &self.expose) {
            (Some(read), _) => read.path(field).to_owned(),
            (None, Some(expose)) => format!("{}/{field}", expose.path.0),
            // An accepted order is its own result.
            (None, None) => format!("/{field}"),
        }
    }
}

/// The native step and the activity that supplied a role, by visit.
type Outputs<'a> = BTreeMap<&'a str, (String, &'a Offer)>;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Exposure {
    /// Only this exit makes the information available.
    on_exit: LocalId,
    /// Part of the response supplied to the next activity.
    path: JsonPointer,
    /// The role of the exposed part of the response.
    produces: LocalId,
}

fn invalid(detail: &'static str) -> CoordinatorError {
    CoordinatorError::new("pack.contract", detail).suggest(
        "Review the installed service's input roles, event projection and declared results.",
    )
}

// Reading individual fields is sound only when their parent cannot
// silently constrain them. A response can additionally require siblings
// on a particular decision, but it cannot override their contracts.
fn record(schema: &Value, allow_conditional: bool) -> Result<()> {
    let invalid_record = || {
        invalid(
            "Declare fields and requirements directly on a record. Put validation on its fields.",
        )
    };
    let object = schema.as_object().ok_or_else(invalid_record)?;
    if schema["type"] != "object"
        || object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "properties"
                    | "required"
                    | "additionalProperties"
                    | "title"
                    | "description"
                    | "$comment"
                    | "examples"
                    | "if"
                    | "then"
            )
        })
    {
        return Err(invalid_record());
    }
    let declared = |keys: &Value| {
        keys.as_array().is_some_and(|keys| {
            keys.iter().all(|key| {
                key.as_str()
                    .is_some_and(|name| schema["properties"].get(name).is_some())
            })
        })
    };
    if object.contains_key("required") && !declared(&schema["required"]) {
        return Err(invalid_record());
    }
    if (object.contains_key("if") || object.contains_key("then"))
        && !(allow_conditional
            && object.contains_key("if")
            && schema["then"]
                .as_object()
                .is_some_and(|then| then.len() == 1)
            && declared(&schema["then"]["required"]))
    {
        return Err(invalid_record());
    }
    Ok(())
}

// This initial profile accepts explicit object properties only. Optional results
// can only be offered behind the producer's named exit.
fn property<'a>(mut schema: &'a Value, pointer: &JsonPointer, required: bool) -> Result<&'a Value> {
    for token in pointer.0.split('/').skip(1) {
        record(schema, true)?;
        let key = token.replace("~1", "/").replace("~0", "~");
        if required
            && !schema["required"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|v| v == &key))
        {
            return Err(invalid("An input depends on an optional field."));
        }
        schema = schema["properties"]
            .get(&key)
            .ok_or_else(|| invalid("The contract does not declare the selected field."))?;
    }
    Ok(schema)
}

// Use the native schema walker with no implicit reference scope. Unknown
// Coordinator markers must not be interpreted as inert JSON Schema keywords.
fn inline_schema(schema: &Value) -> Result<()> {
    let schemas = super::Schemas {
        types: &BTreeMap::new(),
        operations: &BTreeMap::new(),
        completions: false,
    };
    let mut resolved = schemas.walk(schema, "", "", &mut BTreeSet::new(), 0)?;
    // A relative pointer can mean different things at the two roots.
    // Use the native walker so literal values named "$ref" remain legal.
    super::rebase_schema(&mut resolved, "/service", "")?;
    if &resolved != schema {
        return Err(invalid(
            "Use inline field contracts independent of their schema root.",
        ));
    }
    definition::compile_schema(schema)?;
    Ok(())
}

// Accept an always-required field or a sibling required by this precise
// decision. Arbitrary implications between JSON Schemas are out of scope.
fn supplied(response: &Value, decision: &JsonPointer, result: &Exposure) -> Result<()> {
    if property(response, &result.path, true).is_ok() {
        return Ok(());
    }
    let split = |path: &JsonPointer| {
        path.0.rsplit_once('/').map(|(parent, key)| {
            (
                JsonPointer(parent.to_owned()),
                key.replace("~1", "/").replace("~0", "~"),
            )
        })
    };
    if let (Some((parent, key)), Some((other, field))) = (split(decision), split(&result.path)) {
        let object = property(response, &parent, true)?;
        if parent.0 == other.0
            && object["if"] == json!({"properties":{(key):{"const":result.on_exit}}})
            && object["then"]["required"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|v| v == &field))
        {
            return Ok(());
        }
    }
    Err(invalid(
        "Require the exposed field whenever the decision takes this exit.",
    ))
}

impl CoordinatorService {
    pub(super) fn validate_ids(&self, document: &registry_platform_yaml::Document) -> Result<()> {
        use super::{collisions, map_ids};
        let mut namespaces = vec![
            map_ids("/contracts", &self.contracts),
            map_ids("/types", &self.types),
            map_ids("/starts", &self.starts),
            map_ids("/operations", &self.operations),
            map_ids("/offers", &self.offers),
        ];
        for (id, offer) in &self.offers {
            namespaces.push(map_ids(&format!("/offers/{id}/inputs"), &offer.inputs));
            if let Some(question) = &offer.question {
                let base = format!("/offers/{id}/question/answers");
                namespaces.push(map_ids(&base, &question.answers));
            }
            if let Some(ask) = offer.ask() {
                let base = format!("/offers/{id}/{}/offices", ask.purpose.key());
                namespaces.push(map_ids(&base, ask.offices));
            }
            if let Some(table) = &offer.classification {
                namespaces.push(map_ids(
                    &format!("/offers/{id}/classification/observations"),
                    &table.observations,
                ));
            }
        }
        for (id, op) in &self.operations {
            namespaces.push(map_ids(
                &format!("/operations/{id}/completions"),
                &op.completions,
            ));
        }
        for ids in namespaces {
            let errors = collisions(document, "coordinator.service.id-collision", &ids);
            if !errors.is_empty() {
                return Err(CoordinatorError::from_diagnostics(&errors));
            }
        }
        Ok(())
    }
    fn role(&self, name: &LocalId) -> Result<&Value> {
        self.types
            .get(name)
            .map(|schema| schema.0.as_value())
            .ok_or_else(|| invalid("The service does not declare the required role."))
    }

    fn check_start(&self, start: &Start, contracts: &[Value]) -> Result<()> {
        let input = self.role(&start.produces)?;
        let event = start.event.0.as_value();
        inline_schema(event)?;
        event::check(start)?;
        event::check_register(start, contracts)?;
        if !registry_platform_httputil::valid_resource_uri(&start.data_schema) {
            return Err(invalid("The event data schema must be an absolute URI."));
        }
        let AuthoredMapping::Fields { fields } = &start.input else {
            return Err(invalid("Select the start fields from the declared event."));
        };
        if fields.0.is_empty() || fields.0.len() > definition::MAXIMUM_FIELDS {
            return Err(invalid("Select between 1 and 64 fields from the event."));
        }
        let role = &start.produces;
        if input["type"] != "object" || input["additionalProperties"] != false {
            return Err(
                invalid("A start needs a closed record of required fields.").suggest(format!(
                    "Set type: object and additionalProperties: false on the type {role}."
                )),
            );
        }
        let required = input["required"].as_array().into_iter().flatten();
        let required = required.filter_map(Value::as_str).collect::<BTreeSet<_>>();
        let selected = fields
            .0
            .keys()
            .map(|key| key.0.as_str())
            .collect::<BTreeSet<_>>();
        let names = |names: Vec<&&str>| names.into_iter().copied().collect::<Vec<_>>().join(", ");
        let missing = names(required.difference(&selected).collect());
        let extra = names(selected.difference(&required).collect());
        let mut gaps = Vec::new();
        if !missing.is_empty() {
            gaps.push(format!("missing from the input of this start: {missing}"));
        }
        if !extra.is_empty() {
            gaps.push(format!("not required by the type: {extra}"));
        }
        if !gaps.is_empty() {
            let mut error = CoordinatorError::new(
                "pack.contract",
                format!("The start and the type {role} have different fields. {}.", gaps.join(". ")),
            )
            .suggest(format!("Add each field in three places: the event contract, the input of the start, and the required fields of {role}. Or remove it from all three."));
            error.field = Some("/input/fields".into());
            return Err(error);
        }
        record(input, false)?;
        for (key, member) in &fields.0 {
            let Member::Input { path: Some(path) } = member else {
                return Err(invalid("Every start field needs a reference to the event."));
            };
            let at_field = |mut error: CoordinatorError| {
                error.field = Some(format!("/input/fields/{}", key.0).into());
                error
            };
            if property(event, path, true).map_err(at_field)? != &input["properties"][&key.0] {
                return Err(at_field(CoordinatorError::new(
                    "pack.contract",
                    format!("The field {} has one contract in the type {role} and another in the event.", key.0),
                )
                .suggest("Give the field in types and the field in the event of this start the same type and limits.")));
            }
        }
        self.check_start_identity(start)
    }

    fn exits(&self, offer: &Offer) -> Result<Vec<String>> {
        for role in offer.inputs.values() {
            record(self.role(role)?, false)?;
        }
        let op = self
            .operations
            .get(&offer.operation)
            .ok_or_else(|| invalid("The activity names an unknown operation."))?;
        if offer.inputs.is_empty() || offer.inputs.len() > 64 {
            return Err(invalid(
                "Declare between one and 64 input roles for this activity.",
            ));
        }
        if offer.record.is_some() || op.uses == Uses::ReadRecord {
            return self.record_exits(offer);
        }
        if offer.disposition.is_some() || op.uses == Uses::InvokeAction {
            return self.disposition_exits(offer);
        }
        if offer.function.is_some() || op.uses == Uses::InvokeServiceFunction {
            return self.function_exits(offer);
        }
        if matches!(offer.kind, Work::AskForAnswer | Work::AskForDecision) {
            return self.office_exits(offer);
        }
        let (Uses::ExternalGet, Some(_), Some(decision), false) =
            (&op.uses, &op.path, &offer.decision, offer.ask().is_some())
        else {
            return Err(invalid(
                "A read needs an external GET with a path and a decision. Use ask-for-answer for a question and ask-for-decision for a review.",
            ));
        };
        if matches!(offer.kind, Work::CheckReport) == op.completions.is_empty() {
            return Err(invalid(
                "Use a declared read, with a completion only for report checks.",
            ));
        }
        self.check_query(offer)?;
        let response = op
            .response_schema
            .as_ref()
            .ok_or_else(|| invalid("The read needs a response contract."))?
            .0
            .as_value();
        // External reads return only the HTTP status and body. A non-success
        // response must not accidentally establish a business result.
        record(response, false)?;
        let status = &response["properties"]["status"];
        if response["additionalProperties"] != false
            || !response["required"].as_array().is_some_and(|keys| {
                keys.len() == 2
                    && keys.iter().any(|k| k == "status")
                    && keys.iter().any(|k| k == "body")
            })
            || status["type"] != "integer"
            || !status["const"]
                .as_u64()
                .is_some_and(|n| (200..300).contains(&n) && !matches!(n, 204 | 205))
            || !definition::compile_schema(status)?.is_valid(&status["const"])
            || !decision.0.starts_with("/body/")
        {
            return Err(invalid("Require the read's exact successful HTTP status and body, with a decision inside the body."));
        }
        if let Some(expose) = &offer.expose {
            if matches!(offer.kind, Work::CheckReport) {
                return Err(invalid("A report can finish after its first read. Use a direct read to supply fields to later activities."));
            }
            record(self.role(&expose.produces)?, false)?;
            if property(response, &expose.path, false)? != self.role(&expose.produces)? {
                return Err(invalid(
                    "The declared result differs from the exposed field.",
                ));
            }
            supplied(response, decision, expose)?;
        }
        let decision = property(response, decision, true)?;
        if decision["type"] != "string" {
            return Err(invalid("Declare the decision as a string."));
        }
        let validator = definition::compile_schema(decision)?;
        let exits = decision["enum"]
            .as_array()
            .ok_or_else(|| invalid("The decision needs a finite list of results."))?;
        let mut names = exits
            .iter()
            .map(|exit| {
                if !validator.is_valid(exit) {
                    return Err(invalid(
                        "A listed exit cannot satisfy the decision contract.",
                    ));
                }
                exit.as_str()
                    .and_then(|id| LocalId::new(id).ok())
                    .map(LocalId::into_string)
                    .ok_or_else(|| invalid("Give each result a local identifier."))
            })
            .collect::<Result<Vec<_>>>()?;
        if names.iter().any(|id| id == PENDING_EXIT) {
            return Err(invalid("Reserve pending-at-limit for the report timer."));
        }
        if let Some(table) = &offer.classification {
            table.validate(offer, response, &names)?;
            let pending = op
                .completions
                .values()
                .next()
                .map(|wait| wait.pending_result.as_str());
            if pending.is_some_and(|key| !names.iter().any(|raw| raw == key)) {
                return Err(invalid(
                    "The pending observation must be a declared provider result.",
                ));
            }
            if pending == Some(table.on_result.as_str())
                || matches!(table.on_result.as_str(), "pending" | "withheld")
                || table
                    .findings
                    .iter()
                    .any(|finding| matches!(finding.as_str(), "pending" | "withheld"))
            {
                return Err(invalid("Classify only a completed observation. Keep pending and withheld replies separate."));
            }
            let all: Vec<_> = names
                .iter()
                .map(String::as_str)
                .chain(table.findings.iter().map(LocalId::as_str))
                .chain([PENDING_EXIT])
                .collect();
            if all.iter().copied().collect::<BTreeSet<_>>().len() != all.len()
                || !registry_platform_yaml::lookalike_local_id_pairs(all.iter().copied()).is_empty()
                || names.len() + table.findings.len() > 33
            {
                return Err(invalid(
                    "Use distinct provider results and findings, with at most 32 final routes.",
                ));
            }
            let index = names
                .iter()
                .position(|id| id == table.on_result.as_str())
                .expect("checked result for classification");
            names.splice(
                index..=index,
                table.findings.iter().map(ToString::to_string),
            );
        }
        if let Some(observation) = op.completions.values().next() {
            if op.completions.len() != 1 || names.len() < 2 {
                return Err(invalid(
                    "Declare one observation rule and a final report result.",
                ));
            }
            let pending = names
                .iter_mut()
                .find(|name| *name == observation.pending_result.as_str())
                .ok_or_else(|| invalid("The pending observation must be a declared result."))?;
            *pending = PENDING_EXIT.to_owned();
        }
        if names.is_empty()
            || names.len() > 64
            || names.iter().collect::<BTreeSet<_>>().len() != names.len()
            || !registry_platform_yaml::lookalike_local_id_pairs(names.iter().map(String::as_str))
                .is_empty()
        {
            return Err(invalid("Declare one to 64 distinct results."));
        }
        if offer.expose.as_ref().is_some_and(|expose| {
            expose.on_exit.as_str() == PENDING_EXIT
                || !names.iter().any(|id| id == expose.on_exit.as_str())
        }) {
            return Err(invalid("The exposed result names an unknown exit."));
        }
        Ok(names)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Discover,
    Draft,
    Plan,
    Rehearse,
    Example,
    Promote,
    ExportActivity,
    PlaceActivity,
}

// A service names the offices its policies were reviewed for. The local
// installation must have prepared each one before an owner can choose it.
fn check_offices(installation: &packs::Installation) -> Result<()> {
    let mut policies = BTreeMap::new();
    for (alias, service) in &installation.services {
        for (id, offer) in &service.offers {
            let Some(ask) = offer.ask() else {
                continue;
            };
            let key = ask.purpose.key();
            let results = ask.results().collect::<Vec<_>>();
            for (office, terms) in ask.offices {
                let work = format!("{alias}.{id}");
                let [name, version, _] = terms.policy();
                let (other, purpose, known) = policies
                    .entry(terms.policy())
                    .or_insert_with(|| (work.clone(), ask.purpose, results.clone()));
                if *purpose != ask.purpose {
                    return Err(CoordinatorError::new(
                        "pack.contract",
                        format!("{other} and {work} name the same policy {name} version {version}, one for a question and one for a decision. A policy serves only one of them."),
                    )
                    .at(
                        format!("packs/{alias}/{}", service.entry_file),
                        format!("/offers/{id}/{key}/offices/{office}"),
                    )
                    .suggest("Name a policy with purpose answer for the question and one with purpose approval for the decision."));
                }
                // The policy settles what it can record, whichever activity
                // sends the request. A status left out would have no route.
                if ask.purpose == question::Purpose::Approval && *known != results {
                    return Err(CoordinatorError::new(
                        "pack.contract",
                        format!(
                            "{other} and {work} use the same policy {name} version {version} but declare different decisions: {} and {}.",
                            known.join(", "),
                            results.join(", ")
                        ),
                    )
                    .at(
                        format!("packs/{alias}/{}", service.entry_file),
                        format!("/offers/{id}/{key}/decisions"),
                    )
                    .suggest("Declare every status that the policy can record in both activities."));
                }
                if !installation.work_lists.contains_key(office) {
                    return Err(CoordinatorError::new(
                        "pack.contract",
                        format!("The {key} names office {office}, which this installation has not prepared."),
                    )
                    .at(
                        format!("packs/{alias}/{}", service.entry_file),
                        format!("/offers/{id}/{key}/offices/{office}"),
                    )
                    .suggest("Add the office to workLists in dependencies.yaml or select a service for your offices."));
                }
            }
        }
    }
    for (alias, service) in &installation.services {
        for (id, offer) in &service.offers {
            for (name, result) in offer.ask().iter().flat_map(|ask| ask.results_of()) {
                let office = installation.work_lists.get(&result.office);
                if office.is_none_or(|office| office.questions.is_none()) {
                    return Err(CoordinatorError::new(
                        "pack.contract",
                        format!("The decision shows an answer of the office {}, which answers no questions in this installation.", result.office),
                    )
                    .at(
                        format!("packs/{alias}/{}", service.entry_file),
                        format!("/offers/{id}/review/resultsOf/{}/office", name.0),
                    )
                    .suggest("Add questions to this office in dependencies.yaml, or name an office that has them."));
                }
            }
        }
    }
    for (office, entry) in &installation.work_lists {
        let refused = |path: String, reason: String, action: &str| {
            CoordinatorError::new("coordinator.dependencies.office-fact", reason)
                .at("dependencies.yaml", format!("/workLists/{office}/{path}"))
                .suggest(action)
        };
        if let Some(questions) = &entry.questions {
            // An answer never counts as an approval, so no policy serves both.
            let decides = policies.iter().find(|(policy, (_, purpose, _))| {
                policy[0] == questions.policy.as_str() && *purpose == question::Purpose::Approval
            });
            if let Some((_, (work, ..))) = decides {
                return Err(refused(
                    "questions/policy".into(),
                    format!("{work} uses the policy {} for a decision. An answer to a question is not an approval.", questions.policy),
                    "Name the general policy of this office with purpose answer.",
                ));
            }
        }
        for (index, fact) in entry.facts.iter().enumerate() {
            let Some(source) = &fact.from else {
                continue;
            };
            let Some(service) = installation.services.get(source.pack.as_str()) else {
                return Err(refused(
                    format!("facts/{index}/from/pack"),
                    format!("No installed service has the alias {}.", source.pack),
                    "Use an alias from releases.",
                ));
            };
            let Some(schema) = service.types.get(&source.kind) else {
                return Err(refused(
                    format!("facts/{index}/from/type"),
                    format!(
                        "The service {} declares no type {}.",
                        source.pack, source.kind
                    ),
                    "Use a type that this service declares.",
                ));
            };
            let schema = schema.0.as_value();
            let field = &source.field.0;
            let required = schema["required"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == field));
            if !required || schema["properties"][field]["type"] != "string" {
                return Err(refused(
                    format!("facts/{index}/from/field"),
                    format!(
                        "The type {} has no required text field {field}.",
                        source.kind
                    ),
                    "Use a required text field of this type.",
                ));
            }
        }
    }
    Ok(())
}

fn checked_offers(
    services: &BTreeMap<String, CoordinatorService>,
) -> Result<(draft::Starts<'_>, draft::Offers<'_>)> {
    let mut starts = BTreeMap::new();
    let mut offers = BTreeMap::new();
    for (alias, service) in services {
        let entry = format!("packs/{alias}/{}", service.entry_file);
        let within = |field: String| {
            let entry = entry.clone();
            move |error: CoordinatorError| {
                if error.file.is_some() {
                    return error;
                }
                let member = error.field.as_deref().unwrap_or_default();
                let field = format!("{field}{member}");
                error.at(entry, field)
            }
        };
        // Labels recur in every placement in the diagram and must be
        // readable as standalone choices in an editor.
        let named_starts = service
            .starts
            .iter()
            .map(|(id, s)| ("starts", id, &s.label));
        let named_offers = service
            .offers
            .iter()
            .map(|(id, o)| ("offers", id, &o.label));
        for (list, id, label) in named_starts.chain(named_offers) {
            if !valid_line(label) {
                return Err(within(format!("/{list}/{id}/label"))(invalid(
                    "Give every start and activity a nonblank label of at most 512 bytes.",
                )));
            }
        }
        for (id, schema) in &service.types {
            inline_schema(schema.0.as_value()).map_err(within(format!("/types/{id}")))?;
        }
        let contracts = service.check_contracts(alias)?;
        for (op_id, op) in &service.operations {
            if op.uses != Uses::InvokeAction && op.action.is_some() {
                return Err(within(format!("/operations/{op_id}/action"))(invalid(
                    "Only breg.invoke-action/v1 operations accept an action selection.",
                )));
            }
            if op.uses == Uses::InvokeServiceFunction && op.service_function.is_none() {
                return Err(CoordinatorError::new(
                    "pack.contract",
                    "service.invoke-function/v1 operations require serviceFunction.",
                )
                .at(
                    format!("packs/{alias}/{}", service.entry_file),
                    format!("/operations/{op_id}/serviceFunction"),
                )
                .suggest(
                    "Set serviceFunction to the local identifier of the bound service function.",
                ));
            }
            if op.uses != Uses::InvokeServiceFunction && op.service_function.is_some() {
                return Err(CoordinatorError::new(
                    "pack.contract",
                    "Only service.invoke-function/v1 operations accept serviceFunction.",
                )
                .at(
                    format!("packs/{alias}/{}", service.entry_file),
                    format!("/operations/{op_id}/serviceFunction"),
                )
                .suggest(
                    "Remove serviceFunction or use service.invoke-function/v1 for this operation.",
                ));
            }
            if let Some(path) = &op.path {
                request::check_path(path).map_err(within(format!("/operations/{op_id}/path")))?;
            }
            if let Some(response) = &op.response_schema {
                inline_schema(response.0.as_value())
                    .map_err(within(format!("/operations/{op_id}/responseSchema")))?;
            }
        }
        for (id, source) in &service.starts {
            service.check_start(source, &contracts).map_err(|error| {
                let field = format!("/starts/{id}{}", error.field.as_deref().unwrap_or(""));
                error.at(format!("packs/{alias}/{}", service.entry_file), field)
            })?;
            starts.insert(format!("{alias}.{id}"), (alias, source));
        }
        for (id, offer) in &service.offers {
            offers.insert(
                format!("{alias}.{id}"),
                InstalledOffer {
                    alias,
                    id,
                    work: offer,
                    exits: service.exits(offer).map_err(|error| {
                        let field = format!("/offers/{id}{}", error.field.as_deref().unwrap_or(""));
                        error.at(format!("packs/{alias}/{}", service.entry_file), field)
                    })?,
                    service,
                    inputs: offer
                        .inputs
                        .iter()
                        .map(|(slot, role)| (slot, (alias.as_str(), role)))
                        .collect(),
                    services,
                    asked: None,
                },
            );
        }
        service.check_query_paths().map_err(within(String::new()))?;
    }
    if starts.len() > 256 || offers.len() > 256 {
        return Err(invalid("Select up to 256 starts and 256 activities."));
    }
    Ok((starts, offers))
}

/// What each decision of a service asks of each office that can take it.
fn decision_requests(installation: &packs::Installation) -> Vec<packs::DecisionRequest<'_>> {
    let mut requests = Vec::new();
    for (alias, service) in &installation.services {
        for (id, offer) in &service.offers {
            let ask = offer.ask();
            let Some(ask) = ask.filter(|ask| ask.purpose == question::Purpose::Approval) else {
                continue;
            };
            for (office, terms) in ask.offices {
                let [policy, version, digest] = terms.policy();
                let answers = ask.results_of();
                requests.push(packs::DecisionRequest {
                    activity: format!("{alias}.{id}"),
                    office,
                    policy,
                    version,
                    digest,
                    statuses: ask.results().collect(),
                    shown: ask.show.keys().map(|name| name.0.as_str()).collect(),
                    answers: answers
                        .map(|(name, result)| (name.0.as_str(), result.part))
                        .collect(),
                });
            }
        }
    }
    requests
}

/// Describe what the general policies of the offices must say in Casework,
/// and compare them with a Casework project when its directory is given.
pub(crate) fn office_policies(
    root: &Path,
    casework: Option<&Path>,
    deny_warnings: bool,
) -> Result<Value> {
    let read = crate::project_read::ProjectRead::start(root, true)?;
    let mut diagnostics = registry_platform_yaml::Report::default();
    let installation = packs::installed_services(root, &mut diagnostics)?;
    checked_offers(&installation.services)?;
    check_offices(&installation)?;
    let decisions = decision_requests(&installation);
    let report = packs::describe_policies(
        &installation,
        &decisions,
        casework,
        diagnostics,
        deny_warnings,
    )?;
    read.finish()?;
    Ok(report)
}

/// Texts name steps by title, and `identifiers` says where their identifiers go.
pub(crate) fn describe(
    root: &Path,
    start: Option<&str>,
    after: &[String],
    deny_warnings: bool,
    mode: Mode,
    identifiers: Identifiers,
) -> Result<Value> {
    let read = crate::project_read::ProjectRead::start(root, true)?;
    let mut diagnostics = registry_platform_yaml::Report::default();
    let installation = packs::installed_services(root, &mut diagnostics)?;
    let services = &installation.services;
    let (starts, offers) = checked_offers(services)?;
    check_offices(&installation)?;
    draft::share::verify(root, &installation, &offers, &mut diagnostics)?;
    if deny_warnings && registry_platform_config::has_denied_warnings(diagnostics.diagnostics()) {
        return Err(CoordinatorError::from_report(diagnostics));
    }
    if after.len() > 64 {
        return Err(invalid(
            "Select up to 256 starts, 256 activities and 64 visits.",
        ));
    }
    if mode != Mode::Discover {
        let mut titles = draft::titles::Titles::default();
        let report = draft::render(
            root,
            mode,
            &installation,
            &starts,
            &offers,
            diagnostics,
            deny_warnings,
            &mut titles,
        );
        let report = titles.apply(report, identifiers)?;
        read.finish()?;
        return Ok(report);
    }
    let mut known = suppliers::Facts::default();
    let mut latest_decisions: BTreeMap<String, &str> = BTreeMap::new();
    let mut consumed_roles: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut last_disposition: Option<String> = None;
    let mut unanswered = false;
    if let Some(id) = start {
        let &(alias, source) = starts
            .get(id)
            .ok_or_else(|| invalid("Choose an installed start."))?;
        known.start(alias, source);
    }
    for visit in after {
        let (id, exit) = visit
            .split_once('=')
            .ok_or_else(|| invalid("Choose an activity and an exit."))?;
        let installed = offers
            .get(id)
            .ok_or_else(|| invalid("Choose an installed activity."))?;
        if unanswered {
            return Err(invalid(
                "Work cannot continue while a request is still open with the office. End that route with a follow-up.",
            ));
        }
        let disposition_ready = installed.disposition().is_none_or(|disp| {
            let role = installed.work.inputs[&disp.record].as_str();
            !consumed_roles.contains(&(installed.alias.as_str(), role))
                && latest_decisions
                    .get(&format!("{}.{}", installed.alias, disp.decision))
                    .copied()
                    == Some(disp.on_decision.as_str())
        });
        let function_ready = installed.after().is_none_or(|after| {
            last_disposition.as_deref() == Some(format!("{}.{after}", installed.alias).as_str())
        });
        let order_ready = installed.needed_decision().is_none_or(|needed| {
            latest_decisions
                .get(&format!("{}.{}", installed.alias, needed.decision))
                .copied()
                == Some(needed.on_decision)
        });
        if !disposition_ready
            || !function_ready
            || !order_ready
            || !installed.exits.iter().any(|id| id == exit)
            || installed
                .facts()
                .iter()
                .any(|(pack, role)| known.count(pack, role) != 1)
        {
            return Err(invalid(
                "Choose an available result and one source per input. Use a draft to choose between earlier reads.",
            ));
        }
        known.follow(installed, visit, exit, true);
        if let Some(read) = installed.record() {
            let alias = installed.alias.as_str();
            let role = read.produces.as_str();
            consumed_roles.remove(&(alias, role));
            latest_decisions.retain(|decision_id, _| {
                offers.get(decision_id).is_none_or(|offer| {
                    offer.alias.as_str() != alias
                        || offer
                            .ask()
                            .and_then(|ask| ask.subject_role(offer.work))
                            .map(LocalId::as_str)
                            != Some(role)
                })
            });
        }
        if installed
            .ask()
            .is_some_and(|ask| ask.purpose == question::Purpose::Approval)
        {
            latest_decisions.insert(id.to_owned(), exit);
        }
        if let Some(disp) = installed.disposition() {
            consumed_roles.insert((
                installed.alias.as_str(),
                installed.work.inputs[&disp.record].as_str(),
            ));
        }
        last_disposition = (installed.disposition().is_some() && exit == record_read::NEXT_EXIT)
            .then(|| id.to_owned());
        unanswered = installed.ask().is_some() && exit == PENDING_EXIT;
    }
    let starts: Vec<_> = starts
        .iter()
        .map(|(id, (_, source))| {
            json!({
                "id":id,"label":source.label,"source":source.source,"eventType":source.event_type,
                "dataSchema":source.data_schema,"produces":source.produces
            })
        })
        .collect();
    let mut question_bytes = 0;
    let next = offers.iter().filter(|_| !unanswered);
    let activities = next.map(|(id, installed)| {
        let offer = installed.work;
        let mut missing: BTreeSet<_> = installed.facts().into_iter().filter(|(pack, role)| known.count(pack, role) == 0).map(|fact| installed.fact_name(fact)).collect();
        if let Some(disp) = installed.disposition() {
            let role = offer.inputs[&disp.record].as_str();
            let ready = !consumed_roles.contains(&(installed.alias.as_str(), role))
                && latest_decisions
                    .get(&format!("{}.{}", installed.alias, disp.decision))
                    .copied()
                    == Some(disp.on_decision.as_str());
            if !ready {
                missing.insert(format!("{}.{}", disp.decision, disp.on_decision));
            }
        }
        if let Some(needed) = installed.needed_decision() {
            let result = latest_decisions.get(&format!("{}.{}", installed.alias, needed.decision));
            if result.copied() != Some(needed.on_decision) {
                missing.insert(format!("{}.{}", needed.decision, needed.on_decision));
            }
        }
        if let Some(after) = installed.after() {
            let after_id = format!("{}.{after}", installed.alias);
            if last_disposition.as_deref() != Some(after_id.as_str()) {
                missing.insert(format!("{after}.{}", record_read::NEXT_EXIT));
            }
        }
        let ambiguous: BTreeSet<_> = installed.facts().into_iter().filter(|(pack, role)| known.count(pack, role) > 1).map(|fact| installed.fact_name(fact)).collect();
        let op = installed.read();
        let mut entry = json!({"id":id,"label":offer.label,"kind":offer.kind,"inputs":offer.inputs,"missing":missing,
            "ambiguous":ambiguous,"exits":installed.exits,"uses":op.uses,"connection":op.connection,
            "completions":op.completions});
        match (
            installed.ask(),
            installed.disposition(),
            installed.service_function(),
        ) {
            (Some(ask), _, _) => {
                let key = ask.purpose.key();
                entry[key] = installed.describe_ask(&ask)?;
                question_bytes += entry[key].to_string().len();
                if question_bytes > 1024 * 1024 {
                    return Err(invalid(
                        "The selected services require too many fields to review together.",
                    ));
                }
            }
            (None, Some(disp), _) => {
                entry["disposition"] = installed.describe_disposition(disp)?;
                question_bytes += entry["disposition"].to_string().len();
                if question_bytes > 1024 * 1024 {
                    return Err(invalid(
                        "The selected services require too many fields to review together.",
                    ));
                }
            }
            (None, None, Some(func)) => {
                entry["function"] = installed.describe_function(func)?;
                question_bytes += entry["function"].to_string().len();
                if question_bytes > 1024 * 1024 {
                    return Err(invalid(
                        "The selected services require too many fields to review together.",
                    ));
                }
            }
            (None, None, None) => {
                entry["request"] = installed.request();
                if installed.record().is_some() {
                    question_bytes += entry["request"].to_string().len();
                    if question_bytes > 1024 * 1024 {
                        return Err(invalid(
                            "The selected services require too many fields to review together.",
                        ));
                    }
                }
            }
        }
        Ok(entry)
    }).collect::<Result<Vec<_>>>()?;
    let mut report = json!({"capability":"procedure-authoring/v1","starts":starts,"activities":activities,
        "offices":installation.offices(),"diagnostics":diagnostics.to_json_value()});
    if unanswered {
        report["endingOnly"] = json!(true);
    }
    Ok(report)
}

#[cfg(feature = "schema")]
pub fn service_schema() -> std::result::Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(CoordinatorService))?;
    super::maps(&mut schema);
    crate::schema::finish(
        &mut schema,
        SERVICE_VERSION,
        "CoordinatorService",
        "https://id.registrystack.org/schemas/coordinator/service/service.v1.schema.json",
    );
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}
