// SPDX-License-Identifier: Apache-2.0
//! Versioned project declarations. Service grants belong to roots, never to
//! an imported definition. A projection and a private receipt are independent.
use crate::{
    check::available, fields::field_name, problem, schedule::Schedule, words, Basis, Callers,
    Checked, CopyOrigin, Diagnostic, Expectation, Field, Fields, FlowExample, FlowProject, Index,
    Kind, Mapping, Plan, Process, ProcessFile, Service, Step, Type, Wait,
};
use registry_platform_yaml::{BoundedU32, Digest, LocalId, ProjectIdentity, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod exclusive;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectV2 {
    pub project: ProjectIdentity,
    pub processes: BTreeMap<LocalId, ProcessV2>,
    #[serde(default)]
    pub decisions: UniqueList<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scripts: BTreeMap<LocalId, crate::script::Script>,
    #[serde(default)]
    pub connections: BTreeMap<LocalId, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub http_requests: BTreeMap<LocalId, crate::external::HttpRequest>,
    #[serde(default)]
    pub copies: BTreeMap<LocalId, CopyOrigin>,
    #[serde(default)]
    pub imports: BTreeMap<LocalId, Import>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessV2 {
    /// Relative BPMN file in the project's processes directory.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^processes/[a-z][a-z0-9_-]{0,63}\.bpmn$"))
    )]
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callers: Option<Callers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_service: Option<Service>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callable: Option<Callable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_deadline_days: Option<BoundedU32<1, 3650>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub file: String,
    pub process: LocalId,
    pub digest: Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Callable {
    pub inputs: Fields,
    pub returns: BTreeMap<LocalId, Return>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Return {
    #[serde(default)]
    pub fields: Index<ReturnField>,
    #[serde(default)]
    pub sources: BTreeMap<LocalId, PrivateSource>,
}

// Let the shared reader visit the Field members directly, so an invalid
// bound or unknown key is reported at its own position in the source.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ReturnField {
    pub from: String,
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/return-field"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub shape: Field,
}

impl Serialize for ReturnField {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Projection<'a> {
            from: &'a str,
            #[serde(flatten)]
            shape: &'a Field,
        }
        Projection {
            from: &self.from,
            shape: &self.shape,
        }
        .serialize(serializer)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PrivateSource {
    pub step: LocalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<LocalId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExampleV2 {
    pub process: LocalId,
    pub input: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_at: Option<String>,
    pub events: Vec<ExampleEvent>,
    pub expect: Expectation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExampleEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advance_seconds: Option<BoundedU32<1, 315360000>>,
}

#[derive(Clone, Debug)]
pub(crate) struct Timeline {
    pub start: Option<i64>,
    pub events: Vec<ExampleEvent>,
}

pub(crate) fn instant(text: &str) -> Option<i64> {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    let t = OffsetDateTime::parse(text, &Rfc3339)
        .ok()?
        .unix_timestamp_nanos();
    // Never make a sub-millisecond instant eligible early.
    i64::try_from(-(-t).div_euclid(1_000_000)).ok()
}

impl ExampleV2 {
    pub(crate) fn split(self) -> Checked<(FlowExample, Timeline)> {
        let invalid = || {
            problem("example.event","events","A v2 event or starting instant is invalid.",
            "Set startAt with an explicit UTC offset. Supply one step and response or one positive advanceSeconds per event.")
        };
        let start = match self.start_at {
            None => None,
            Some(t) => Some(instant(&t).ok_or_else(invalid)?),
        };
        if self.events.len() > 10000
            || self.events.iter().any(|e| {
                !matches!(
                    (&e.step, &e.response, &e.advance_seconds),
                    (None, None, Some(_)) | (Some(_), Some(Value::Object(_)), None)
                )
            })
        {
            return Err(invalid());
        }
        Ok((
            FlowExample {
                process: self.process,
                input: self.input,
                expect: self.expect,
                clock: Vec::new(),
                responses: Index::new(),
            },
            Timeline {
                start,
                events: self.events,
            },
        ))
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Composition {
    pub requirements: Index<crate::Requirements>,
    #[cfg_attr(feature = "schema", schemars(default))]
    #[serde(skip_serializing_if = "Index::is_empty")]
    pub scripts: Index<crate::script::Script>,
    #[cfg_attr(feature = "schema", schemars(default))]
    #[serde(skip_serializing_if = "Index::is_empty")]
    pub script_pins: Index<crate::script::Pins>,
    // Rebuilt only from the reviewed package bytes, never from serialized code.
    #[serde(skip)]
    pub(crate) compiled_scripts: Index<crate::script::Compiled>,
    // Consumed while binding the manifest to independently approved exports.
    #[serde(skip)]
    pub(crate) http_requests: BTreeMap<LocalId, crate::external::HttpRequest>,
    pub interfaces: Index<Callable>,
    pub imports: Index<Import>,
    pub deadlines_days: Index<u32>,
    /// Only root services can own a schedule. Keys are process IDs.
    #[cfg_attr(feature = "schema", schemars(default))]
    #[serde(skip_serializing_if = "Index::is_empty")]
    pub schedules: Index<Schedule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_rules_revision: Option<&'static str>,
    pub definitions: Index<String>,
    pub products: Index<BTreeSet<String>>,
    pub returns: Index<Fields>,
    pub bounds: Index<crate::limits::Bounds>,
    // Computed with the bounds of each checked procedure, including imports.
    #[serde(skip)]
    pub(crate) operation_peaks: Index<Index<u64>>,
    #[serde(skip)]
    exclusive: Index<exclusive::Summary>,
    // Rebuilt from checked operations, including transitive calls. A
    // service cannot discharge these constraints with its own literals.
    #[serde(skip)]
    pub(crate) start_inputs: Index<Index<crate::Origin>>,
}

fn invalid(id: &str, message: &str, fix: &str) -> Diagnostic {
    problem("call.contract", id, message, fix)
}

fn other_start(id: &str, field: &str) -> Diagnostic {
    invalid(
        id,
        &format!(
            "This step needs \"{field}\" from another start than the other steps of this process."
        ),
        "Use steps of the same start together, and move this one into a process of its own.",
    )
}

impl Composition {
    pub(crate) fn horizon_seconds(&self, process: &str) -> u64 {
        self.deadlines_days
            .get(process)
            .map_or(crate::Bounds::LIMITS.duration_seconds, |d| {
                u64::from(*d) * 86400
            })
    }
}

impl ProjectV2 {
    pub(crate) fn split(self) -> Checked<(FlowProject, Composition)> {
        let mut c = Composition {
            http_requests: self.http_requests,
            ..Composition::default()
        };
        let mut processes = BTreeMap::new();
        for (key, p) in self.processes {
            if let Some(schedule) = p.schedule {
                if p.as_service.is_none() || p.callers.is_some() || p.callable.is_some() {
                    return Err(problem(
                        "schedule.entry",
                        &format!("processes.{key}.schedule"),
                        "A scheduled start needs its own service role and cannot be called directly.",
                        "Declare asService and remove callers and callable. Use a separate process to share a procedure.",
                    ));
                }
                schedule.validate().map_err(|mut d| {
                    d.object_id = key.to_string();
                    d.field = format!("processes.{key}.schedule.{}", d.field);
                    d.finding.path = format!("/processes/{key}/schedule{}", d.path);
                    d
                })?;
                c.schedules.insert(key.to_string(), schedule);
                c.schedule_rules_revision = Some(crate::schedule::RULES_REVISION);
            }
            if let Some(interface) = p.callable {
                if p.callers.is_some() || p.as_service.is_some() || p.run_deadline_days.is_some() {
                    return Err(invalid(
                        &key,
                        &format!("The procedure \"{key}\" runs with the rights and the deadline of the flow that calls it."),
                        "Remove callers, asService and runDeadlineDays from it, or remove callable.",
                    ));
                }
                if interface.returns.is_empty()
                    || interface.returns.len() > 128
                    || interface.inputs.len() > 128
                {
                    return Err(invalid(
                        &key,
                        &format!("The procedure \"{key}\" needs 1 to 128 returns and at most 128 inputs."),
                        "List one entry under callable.returns for each end of the procedure.",
                    ));
                }
                if let Some((name, _)) = interface.inputs.iter().find(|(name, f)| {
                    !field_name(name)
                        || !f.contract_field(true, false)
                        || !f.on.is_empty()
                        || f.basis == Basis::Unclassified
                        || f.constant && f.basis == Basis::Confirmed
                }) {
                    return Err(invalid(
                        &key,
                        &format!("The input \"{name}\" of the procedure \"{key}\" is not described completely."),
                        "Give it a name of letters and digits, a type with its limits, and a basis. A confirmed input cannot be constant.",
                    ));
                }
                c.interfaces.insert(key.to_string(), interface);
            }
            if let Some(days) = p.run_deadline_days {
                c.deadlines_days.insert(key.to_string(), days.get());
            }
            processes.insert(
                key,
                ProcessFile {
                    file: p.file,
                    callers: p.callers,
                    as_service: p.as_service,
                },
            );
        }
        for (name, mut script) in self.scripts {
            script.infer_outputs();
            c.scripts.insert(name.to_string(), script);
        }
        for (alias, import) in self.imports {
            if processes.contains_key(&alias) {
                return Err(invalid(
                    &alias,
                    &format!("\"{alias}\" is the name of a process and of an import."),
                    "Rename one of them.",
                ));
            }
            c.imports.insert(alias.to_string(), import);
        }
        Ok((
            FlowProject {
                capability_version: Some(BoundedU32::new(2).unwrap()),
                project: self.project,
                processes,
                decisions: self.decisions,
                connections: self.connections,
                copies: self.copies,
            },
            c,
        ))
    }
}

impl Plan {
    pub fn schedule(&self, process: &str) -> Option<&Schedule> {
        self.composition.as_ref()?.schedules.get(process)
    }

    pub fn callable(&self, id: &str) -> Option<&Callable> {
        self.composition.as_ref()?.interfaces.get(id)
    }

    fn controlled_outputs(
        &self,
        parent: &Process,
        step: &Step,
        state: &Fields,
        control: &crate::Control,
    ) -> Checked<Fields> {
        let fail = || {
            problem("call.bounds",&step.id,
            "The call cannot prove a finite, independent result for every item or pass.",
            "Check the source identity and row fields, item and byte limits, permitted concurrency, end codes and the owner's repeat policy.")
        };
        let ordinal = |minimum: i64, maximum: u32, basis| Field {
            kind: Type::Integer,
            minimum: Some(minimum),
            maximum: Some(i64::from(maximum)),
            basis,
            ..Field::default()
        };
        match control {
            crate::Control::Items {
                source,
                item,
                output,
                maximum_items,
                maximum_bytes,
                concurrency,
            } => {
                let list = available(state, source)
                    .filter(|f| {
                        f.kind == Type::Collection
                            && !f.optional
                            && (f.identity.is_some()
                                || crate::local::has_private_paths(parent, source))
                    })
                    .ok_or_else(fail)?;
                let rows = list.maximum_items.ok_or_else(fail)?.get();
                let limit = maximum_items.unwrap_or(rows);
                if limit == 0
                    || limit > rows
                    || *concurrency > limit
                    || *concurrency == 0
                    || parent.steps.contains_key(item)
                    || state
                        .keys()
                        .any(|k| k.split_once('.').is_some_and(|(id, _)| id == item))
                {
                    return Err(fail());
                }
                let mut local = state.clone();
                for (port, shape) in list.items.as_ref().ok_or_else(fail)? {
                    let mut member = shape.clone();
                    if list.basis == Basis::Proposed {
                        member.basis = Basis::Proposed
                    }
                    local.insert(format!("{item}.{port}"), member);
                }
                let mut members =
                    self.single_outputs(parent, step, &local, Some((source, item)))?;
                let mut basis = if list.basis == Basis::Proposed {
                    Basis::Proposed
                } else {
                    Basis::Derived
                };
                for member in members.values_mut() {
                    member.publish = false;
                    if member.basis == Basis::Proposed {
                        basis = Basis::Proposed
                    }
                }
                // Each element includes its closed outcome discriminator.
                // Count brackets and all commas in the canonical list.
                let bytes = crate::work::object_bound(&members)
                    .checked_add(1)
                    .and_then(|b| b.checked_mul(u64::from(limit)))
                    .and_then(|n| n.checked_add(1))
                    .and_then(|b| u32::try_from(b).ok())
                    .ok_or_else(fail)?;
                if maximum_bytes.is_some_and(|max| {
                    max < bytes || max < list.maximum_bytes.map_or(0, |v| v.get())
                }) {
                    return Err(fail());
                }
                let result = Field {
                    kind: Type::Collection,
                    basis,
                    items: Some(members),
                    maximum_items: Some(
                        BoundedU32::new(limit).map_err(|_item_limit_out_of_range| fail())?,
                    ),
                    maximum_bytes: Some(
                        BoundedU32::new(bytes).map_err(|_byte_limit_out_of_range| fail())?,
                    ),
                    ..Field::default()
                };
                Ok(Fields::from([
                    (output.clone(), result),
                    ("count".into(), ordinal(0, limit, basis)),
                ]))
            }
            crate::Control::Repeat {
                while_outcome,
                maximum,
                delay_days,
                exhausted,
            } => {
                let mut result = self.single_outputs(parent, step, state, None)?;
                let original = &result["outcome"];
                let codes = original
                    .codes
                    .iter()
                    .map(|c| c.as_str())
                    .collect::<BTreeSet<_>>();
                if *maximum == 0
                    || *delay_days == 0
                    || !codes.contains(while_outcome.as_str())
                    || codes.contains(exhausted.as_str())
                    || result.contains_key("passes")
                {
                    return Err(fail());
                }
                let basis = original.basis;
                let final_codes = original
                    .codes
                    .iter()
                    .filter(|c| c.as_str() != while_outcome)
                    .cloned()
                    .collect::<Vec<_>>();
                let mut allowed = final_codes.clone();
                allowed.push(LocalId::new(exhausted).map_err(|_invalid_exhausted_code| fail())?);
                result.get_mut("outcome").unwrap().codes =
                    UniqueList::new(allowed).map_err(|_duplicate_repeat_outcome| fail())?;
                result.retain(|name, field| {
                    if name == "outcome" {
                        return true;
                    }
                    let released = final_codes
                        .iter()
                        .filter(|v| field.on.is_empty() || field.on.contains(*v))
                        .cloned()
                        .collect::<Vec<_>>();
                    if released.is_empty() {
                        return false;
                    }
                    field.on = UniqueList::new(released).unwrap();
                    field.on_outcome = true;
                    true
                });
                result.insert("passes".into(), ordinal(1, *maximum, basis));
                Ok(result)
            }
        }
    }

    pub(crate) fn call_outputs(
        &self,
        parent: &Process,
        step: &Step,
        state: &Fields,
    ) -> Checked<Fields> {
        match &step.control {
            Some(control) => self.controlled_outputs(parent, step, state, control),
            None => self.single_outputs(parent, step, state, None),
        }
    }

    fn single_outputs(
        &self,
        parent: &Process,
        step: &Step,
        state: &Fields,
        item: Option<(&str, &str)>,
    ) -> Checked<Fields> {
        let error = || {
            invalid(
                &step.id,
                &format!("The procedure {} cannot be called here.", step.reference),
                "Check its entry under callable in flow.yaml.",
            )
        };
        let c = self.callable(&step.reference).ok_or_else(error)?;
        for (key, field) in &c.inputs {
            let at = format!("{}.{key}", step.id);
            let given = step.inputs.get(key);
            if let Some(fault) = words::input(parent, state, key, field, given, true) {
                return Err(invalid(&at, &fault.message, &fault.fix));
            }
            if let Some(path) = given.and_then(Mapping::source).filter(|path| {
                field.publish && available(state, path).is_some_and(|from| !from.publish)
            }) {
                return Err(invalid(
                    &at,
                    &format!(
                        "The procedure may give the input \"{key}\" to the outside, and {} is not released for that.",
                        words::value(parent, path)
                    ),
                    "Choose a value that its owner publishes, or remove publish from the input of the procedure.",
                ));
            }
        }
        let origins = self
            .composition
            .as_ref()
            .and_then(|c| c.start_inputs.get(&step.reference))
            .ok_or_else(error)?;
        let mut producers = Index::new();
        for (field, origin) in origins {
            let at = format!("{}.{field}", step.id);
            let source = step
                .inputs
                .get(field)
                .and_then(Mapping::source)
                .ok_or_else(|| {
                    invalid(
                        &at,
                        &format!(
                            "The value of \"{field}\" has to be {}.",
                            words::required(self, parent, origin)
                        ),
                        "Take it from there.",
                    )
                })?;
            // An item is not a step or an owner. Check the original collection
            // operation and the named confirmed member separately. No derived
            // projection, sibling or position can stand in for the producer.
            let mut list_origin;
            let (origin, source) = if let Some((collection, _)) =
                item.filter(|(_, row)| source.split_once('.').is_some_and(|(id, _)| id == *row))
            {
                let (_, member) = source.split_once('.').ok_or_else(error)?;
                if origin.field != member
                    || origin.code.is_some()
                    || origin.operation.is_none()
                    || origin.basis == Some(Basis::Proposed)
                    || available(state, source)
                        .is_none_or(|f| f.basis != Basis::Confirmed || f.optional)
                {
                    return Err(invalid(
                        &at,
                        &format!(
                            "The input \"{field}\" needs the confirmed \"{}\" of the row.",
                            origin.field
                        ),
                        "Take that field directly from the row of the list.",
                    ));
                }
                list_origin = origin.clone();
                list_origin.field = parent
                    .direct_source(collection)
                    .and_then(|v| v.split_once('.'))
                    .ok_or_else(error)?
                    .1
                    .to_owned();
                (&list_origin, collection)
            } else {
                (origin, source)
            };
            self.origin(parent, state, &mut producers, origin, source, &at)
                .map_err(|mut d| {
                    if let (Some(provider),Some(operation))=(&origin.provider,&origin.operation){
                        d.finding.message=format!("The input \"{field}\" has to come from {provider}.{operation}, and from the same step as the other values of that record.");
                        d.finding.suggested_action="Take it directly from the step that calls this operation, and take the other values of the record from the same step.".into();
                        return d;
                    }
                    let trigger = origin.trigger.as_ref().map(|t| {
                        let name=t.event.as_ref().or(t.request.as_ref()).map_or("",LocalId::as_str);
                        format!(" from {}.{name} version {}", t.provider, t.version)
                    }).unwrap_or_default();
                    d.finding.message = format!(
                        "The input \"{field}\" of {} has to be start.{}{trigger}.",
                        step.reference,origin.field);
                    let reason = "Take it from the start, and pass it on through every procedure in between. Another field of the same type does not count.";
                    d.finding.suggested_action = reason.into();
                    d.mapping = Some(Box::new(crate::authoring::MappingAdvice {
                        process: parent.id.clone(), step: step.id.clone(), input: field.clone(),
                        from: state.contains_key(source).then(||source.to_owned()),
                        expected: crate::authoring::ExpectedInput {
                            field: c.inputs[field].clone(), origin: Some(Box::new(origin.clone())),
                        },
                        eligible_inputs: Vec::new(), complete: false,
                        reason: reason.into(), related_sources: Vec::new(),
                    }));
                    d
                })?;
        }
        if let Some(extra) = step.inputs.keys().find(|k| !c.inputs.contains_key(*k)) {
            return Err(invalid(
                &step.id,
                &format!("The procedure {} has no input \"{extra}\".", step.reference),
                &if c.inputs.is_empty() {
                    "Remove it. This procedure takes no inputs.".to_owned()
                } else {
                    format!(
                        "Remove it, or use one of: {}.",
                        words::listed(c.inputs.keys())
                    )
                },
            ));
        }
        self.composition
            .as_ref()
            .and_then(|c| c.returns.get(&step.reference))
            .cloned()
            .ok_or_else(error)
    }

    pub(crate) fn check_end(&self, p: &Process, step: &Step, state: &Fields) -> Checked<Fields> {
        let Some(c) = self.callable(&p.id) else {
            return Ok(Fields::new());
        };
        let ret = c
            .returns
            .iter()
            .find(|(k, _)| k.as_str() == step.id)
            .map(|(_, v)| v)
            .ok_or_else(|| {
                invalid(
                    &step.id,
                    "flow.yaml does not say what the procedure returns at this end.",
                    &format!("Add \"{}\" to callable.returns of {}.", step.id, p.id),
                )
            })?;
        if !step.inputs.is_empty() {
            return Err(invalid(
                &step.id,
                "The end of a procedure names no outputs in the drawing.",
                &format!(
                    "Remove them here, and list them under callable.returns of {} in flow.yaml.",
                    p.id
                ),
            ));
        }
        if ret.fields.len() > 128 || ret.sources.len() > 128 {
            return Err(invalid(
                &step.id,
                "The procedure returns more than 128 values or sources at this end.",
                "Return only what the caller uses.",
            ));
        }
        let mut fields = Fields::new();
        for (name, f) in &ret.fields {
            let at = |why: &str, fix: &str| {
                invalid(
                    &format!("{}.{name}", step.id),
                    &format!("The procedure cannot return \"{name}\" at this end: {why}."),
                    fix,
                )
            };
            let value = words::value(p, &f.from);
            let original = available(state, &f.from).ok_or_else(|| {
                at(
                    &words::absent(p, state, &f.from),
                    "Choose a value that is known on every path to this end.",
                )
            })?;
            let mut field = f.shape.clone();
            if field.basis == Basis::Unclassified {
                field.basis = original.basis;
            }
            if !field_name(name)
                || name == "outcome"
                || field.optional
                || field.constant
                || !field.on.is_empty()
                || !field.contract_field(true, true)
            {
                return Err(at(
                    "flow.yaml does not describe it completely",
                    "Give it a type with its limits, and another name than outcome. It cannot be optional, constant or limited to a result.",
                ));
            }
            if !field.accepts_type(original) {
                return Err(at(
                    &words::mismatch(&field, original, &value),
                    "Choose a value that fits, or correct its type in flow.yaml.",
                ));
            }
            if field.publish && !original.publish {
                return Err(at(
                    &format!("{value} is not released for the outside"),
                    "Remove publish, or choose a value that its owner publishes.",
                ));
            }
            fields.insert(name.clone(), field);
        }
        for (name, source) in &ret.sources {
            let fail = || {
                invalid(
                    &step.id,
                    &format!(
                        "The procedure cannot return the source \"{name}\" at this end: {} did not run on every path, or it is no such source.",
                        words::step(p, source.step.as_str())
                    ),
                    "Name a step that a person or a service answers on every path to this end. For a call, name one of its own sources as well.",
                )
            };
            let producer = p.steps.get(source.step.as_str()).ok_or_else(fail)?;
            match (&source.source, producer.kind) {
                (None, Kind::User | Kind::Service)
                    if available(state, &format!("{}.status", source.step)).is_some() => {}
                (Some(name), Kind::Call) => {
                    let f =
                        available(state, &format!("{}.outcome", source.step)).ok_or_else(fail)?;
                    let nested = self.callable(&producer.reference).ok_or_else(fail)?;
                    if f.codes.iter().any(|code| {
                        nested
                            .returns
                            .get(code)
                            .is_none_or(|r| !r.sources.contains_key(name))
                    }) {
                        return Err(fail());
                    }
                }
                _ => return Err(fail()),
            }
        }
        Ok(fields)
    }

    pub(crate) fn check_wait(&self, p: &Process, step: &Step, state: &Fields) -> Checked<()> {
        let Some(Wait::Field(path)) = &step.wait else {
            return Ok(());
        };
        let why = match available(state, path) {
            None => words::absent(p, state, path),
            Some(f) if f.kind == Type::Instant && f.basis == Basis::Confirmed && !f.optional => {
                return Ok(())
            }
            Some(_) => format!(
                "{} is no confirmed date with a time that is always there",
                words::value(p, path)
            ),
        };
        Err(problem(
            "wait.instant",
            &step.id,
            &format!("This wait has no time to end: {why}."),
            "Choose a confirmed date with a time that every path gives, or write a fixed time or duration.",
        ))
    }

    // Follow the checked dependency set without expanding the whole graph.
    // Products have already been computed for every reachable child.
    fn grant_path(&self, root: &Process, alias: &str) -> String {
        let mut path = vec![root.id.clone()];
        let mut p = root;
        let products = &self.composition.as_ref().unwrap().products;
        while let Some(step) = p.steps.values().find(|step| match step.kind {
            Kind::User | Kind::Service => step
                .reference
                .split_once('.')
                .is_some_and(|(a, _)| a == alias),
            Kind::Call => products[&step.reference].contains(alias),
            _ => false,
        }) {
            path.push(step.id.clone());
            if step.kind != Kind::Call {
                break;
            }
            p = &self.processes[&step.reference];
        }
        path.join("/")
    }

    /// Resolve the start constraints once for each reachable field,
    /// without expanding a tree of repeated identical call sites.
    fn start_inputs(&self, p: &Process) -> Checked<Index<crate::Origin>> {
        fn add(
            inputs: &mut Index<crate::Origin>,
            origin: &crate::Origin,
            site: &str,
        ) -> Checked<()> {
            if origin.start {
                if let Some(old) = inputs.get(&origin.field) {
                    if origin.trigger.is_none() || origin.trigger == old.trigger {
                        return Ok(());
                    }
                    if old.trigger.is_some() {
                        return Err(other_start(site, &origin.field));
                    }
                }
                let mut pin = origin.clone();
                // A code narrowed inside the child need not hold on entry.
                pin.code = None;
                inputs.insert(pin.field.clone(), pin);
            }
            for nested in origin.inputs.values() {
                add(inputs, nested, site)?
            }
            Ok(())
        }
        // Keep the original pin through any number of procedure frames.
        let inherit = |inputs: &mut Index<crate::Origin>,
                       origin: &crate::Origin,
                       path: Option<&str>,
                       site: &str|
         -> Checked<()> {
            if origin.operation.is_some()
                && self.callable(&p.id).is_some()
                && path
                    .and_then(|path| p.direct_source(path))
                    .and_then(|path| path.strip_prefix("start."))
                    == Some(&origin.field)
            {
                if let Some(other) = inputs.get(&origin.field) {
                    if serde_json::json!(other) != serde_json::json!(origin) {
                        return Err(other_start(site, &origin.field));
                    }
                }
                inputs.insert(origin.field.clone(), origin.clone());
            } else {
                add(inputs, origin, site)?;
            }
            Ok(())
        };
        let mut inputs = Index::new();
        for step in p.steps.values() {
            if step.kind == Kind::Call {
                for origin in
                    self.composition.as_ref().unwrap().start_inputs[&step.reference].values()
                {
                    inherit(
                        &mut inputs,
                        origin,
                        step.inputs.get(&origin.field).and_then(Mapping::source),
                        &step.id,
                    )?;
                }
            } else if matches!(step.kind, Kind::User | Kind::Service) {
                let op = self.operation(step).ok_or_else(|| {
                    invalid(
                        &step.id,
                        &format!("The operation {} is not there.", step.reference),
                        "Choose an operation of a connection in flow.yaml.",
                    )
                })?;
                for (port, mapping) in &step.inputs {
                    if let Some(origin) = op.origins.get(port) {
                        inherit(&mut inputs, origin, mapping.source(), &step.id)?;
                    }
                }
                for (origin, path) in op.requires.iter().zip(step.evidence_sources()) {
                    inherit(&mut inputs, origin, Some(path), &step.id)?;
                }
                if let Some(initiator) = &op.initiator {
                    inherit(&mut inputs, initiator, step.initiator_source(), &step.id)?;
                }
            }
        }
        Ok(inputs)
    }

    /// Only read-only bodies can repeat without a fresh owner permission.
    /// The human handler can carry one preceding answer in this scope;
    /// never lend its permission to another question or another root.
    fn repeat_authority(&self) -> Checked<()> {
        let c = self.composition.as_ref().unwrap();
        for process in self.processes.values() {
            for call in process.steps.values() {
                let Some(crate::Control::Repeat {
                    maximum,
                    while_outcome,
                    ..
                }) = &call.control
                else {
                    continue;
                };
                let fail = || {
                    problem("repeat.authority",&call.id,
                    "The repeated call can spend a one-time claim or exceed the owner's revisit permission.",
                    "Move writes and notices after the loop. For one repeated question use the owner's exact revisit outcome and maximum passes.").at(&process.definition.file)
                };
                let mut question = None;
                for child in &c.requirements[&call.reference].processes {
                    for step in self.processes[child].steps.values() {
                        let Some(op) = self.operation(step) else {
                            continue;
                        };
                        if op.recovery.method == crate::Method::Read {
                            continue;
                        }
                        if op.activity != crate::Activity::AskAnOffice
                            || child != &call.reference
                            || question.replace(step).is_some()
                        {
                            return Err(fail());
                        }
                    }
                }
                let Some(ask) = question else { continue };
                for root in self
                    .processes
                    .values()
                    .filter(|p| self.callable(&p.id).is_none())
                {
                    let reachable = &c.requirements[&root.id].processes;
                    if !reachable.contains(&process.id) {
                        continue;
                    }
                    let mut allowed = false;
                    for target in reachable {
                        for step in self.processes[target]
                            .steps
                            .values()
                            .filter(|s| !s.source_names.is_empty())
                        {
                            let Some(roles) = self
                                .operation(step)
                                .and_then(|op| op.native.as_ref())
                                .and_then(|pin| pin.answer_roles.as_ref())
                            else {
                                continue;
                            };
                            for rule in roles.values().filter(|r| {
                                r.procedure.as_str() == call.reference && r.step.as_str() == ask.id
                            }) {
                                if !rule.revisit.as_ref().is_some_and(|r| {
                                    r.outcome.as_str() == while_outcome
                                        && *maximum <= r.maximum_passes.get()
                                }) {
                                    return Err(fail());
                                }
                                allowed = true;
                            }
                        }
                    }
                    if !allowed {
                        return Err(fail());
                    }
                }
            }
        }
        Ok(())
    }

    /// Every pending process has a call that cannot be resolved. Name the call
    /// that is wrong itself, not one that only leads to it.
    fn blocked(&self, pending: &Index<Process>) -> Diagnostic {
        let fault = |p: &Process, step: &Step, message: &str, fix: &str| {
            problem("call.graph", &step.id, message, fix).at(&p.definition.file)
        };
        for p in pending.values() {
            for step in p.steps.values().filter(|step| step.kind == Kind::Call) {
                let name = &step.reference;
                if self.callable(name).is_some() {
                    continue;
                }
                if pending.contains_key(name) || self.processes.contains_key(name) {
                    return fault(
                        p,
                        step,
                        &format!("\"{name}\" starts on its own, so no step can call it."),
                        &format!("Call another procedure, or give {name} an entry callable in flow.yaml instead of callers and asService."),
                    );
                }
                let known = self.composition.iter().flat_map(|c| c.interfaces.keys());
                let known = words::listed(known);
                return fault(
                    p,
                    step,
                    &format!("There is no procedure \"{name}\"."),
                    &if known.is_empty() {
                        "Add a process with an entry callable to flow.yaml.".to_owned()
                    } else {
                        format!("Use one of: {known}.")
                    },
                );
            }
        }
        // Every call leads to a pending procedure, so following them ends in a
        // circle after at most one step for each of them.
        let next = |p: &Process| {
            let waits = |s: &&Step| s.kind == Kind::Call && pending.contains_key(&s.reference);
            p.steps.values().find(waits).map(|s| s.id.clone())
        };
        let mut p = pending.values().next().expect("a blocked process");
        for _ in 0..pending.len() {
            let id = next(p).expect("a blocked process waits for a pending one");
            p = &pending[&p.steps[&id].reference];
        }
        let id = next(p).expect("a blocked process waits for a pending one");
        let step = &p.steps[&id];
        fault(
            p,
            step,
            &format!("The procedure \"{}\" leads back to this call, so it would never end.", step.reference),
            "Remove one of the calls in the circle. To run a part again, call its procedure repeatedly.",
        )
    }

    /// Check children before callers. Each checked body is charged every time
    /// it is called. No expansion of the process graph into copied activities.
    pub(crate) fn prepare_composition(
        &mut self,
        query: &mut crate::authoring::Query,
    ) -> Checked<()> {
        let mut pending = std::mem::take(&mut self.processes);
        let mut dated = BTreeSet::new();
        while !pending.is_empty() {
            let resolvable = pending
                .iter()
                .find(|(_, p)| {
                    p.steps.values().all(|s| {
                        s.kind != Kind::Call
                            || self.callable(&s.reference).is_some()
                                && self.processes.contains_key(&s.reference)
                    })
                })
                .map(|(key, _)| key.clone());
            let Some(key) = resolvable else {
                return Err(self.blocked(&pending));
            };
            let mut p = pending.remove(&key).unwrap();
            let file = p.definition.file.clone();
            // Children are checked first, so all callers are still pending.
            let repeat_ends = pending
                .values()
                .flat_map(|parent| parent.steps.values())
                .filter_map(|step| match &step.control {
                    Some(crate::Control::Repeat { while_outcome, .. }) if step.reference == key => {
                        Some(while_outcome.as_str())
                    }
                    _ => None,
                })
                .collect();
            self.check_routes(&mut p, query, repeat_ends).map_err(|d| {
                if d.file.is_empty() {
                    d.at(&file)
                } else {
                    d
                }
            })?;
            let mut products = BTreeSet::new();
            for s in p.steps.values() {
                match s.kind {
                    Kind::User | Kind::Service => {
                        products.insert(s.reference.split_once('.').unwrap().0.to_owned());
                    }
                    Kind::Call => products.extend(
                        self.composition.as_ref().unwrap().products[&s.reference]
                            .iter()
                            .cloned(),
                    ),
                    Kind::Event
                    | Kind::Request
                    | Kind::Callable
                    | Kind::Decide
                    | Kind::Local
                    | Kind::Merge
                    | Kind::Fork
                    | Kind::Join
                    | Kind::Split
                    | Kind::Timer
                    | Kind::Wait
                    | Kind::End => {}
                }
            }
            let mut outputs = Fields::new();
            if let Some(c) = self.callable(&key) {
                let ends: Vec<_> = p.steps.values().filter(|s| s.kind == Kind::End).collect();
                // Every end has its return. Only a return without an end is left.
                if ends.len() != c.returns.len() {
                    let extra = c.returns.keys().map(|k| k.as_str());
                    let extra = extra.filter(|k| ends.iter().all(|end| end.id != *k));
                    return Err(invalid(
                        &key,
                        &format!(
                            "callable.returns of \"{key}\" names {}, and the procedure has no such end.",
                            words::listed(extra)
                        ),
                        "Remove the entry, or draw the end.",
                    )
                    .at("flow.yaml"));
                }
                let mut on: Index<Vec<LocalId>> = Index::new();
                for end in &ends {
                    for (field, shape) in &end.local_outputs {
                        let prev = outputs.insert(field.clone(), shape.clone());
                        if prev.is_some_and(|prev| {
                            !shape.accepts_type(&prev)
                                || !prev.accepts_type(shape)
                                || shape.publish != prev.publish
                        }) {
                            return Err(invalid(
                                &end.id,
                                &format!("The returned value \"{field}\" has another type here than at another end."),
                                "Give it the same type and publish at every end, or use two names.",
                            )
                            .at(&file));
                        }
                        on.entry(field.clone()).or_default().push(
                            LocalId::new(&end.id).map_err(|_invalid_end_id| {
                                invalid(
                                    &end.id,
                                    "Flow cannot use the ID of this end.",
                                    "Begin the ID with a lowercase letter. Use lowercase letters, digits, _ and -.",
                                )
                            })?,
                        );
                    }
                }
                for (field, codes) in on {
                    if codes.len() != ends.len() {
                        let output = outputs.get_mut(&field).unwrap();
                        output.on = UniqueList::new(codes).unwrap();
                        output.on_outcome = true;
                    }
                }
                outputs.insert(
                    "outcome".into(),
                    Field {
                        kind: Type::Code,
                        basis: Basis::Derived,
                        codes: UniqueList::new(c.returns.keys().cloned().collect()).unwrap(),
                        ..Field::default()
                    },
                );
            } else {
                let grants: BTreeSet<_> = p
                    .definition
                    .as_service
                    .iter()
                    .flat_map(|s| s.products.iter().map(|a| a.to_string()))
                    .collect();
                if products != grants {
                    let message = if let Some(alias) = products.difference(&grants).next() {
                        format!(
                            "{} requires connection {alias}. The service role does not cover it.",
                            self.grant_path(&p, alias)
                        )
                    } else {
                        let extra = grants.difference(&products).next().unwrap();
                        format!("No reachable step in {key} uses connection {extra} granted to its service role.")
                    };
                    let mut d=problem("call.grant",&key,&message,
                        "Check the approved role and list exactly the products used by this service and its called procedures. Ask the operator to confirm live access.").at("flow.yaml");
                    d.finding.path = format!("/processes/{key}/asService/products");
                    return Err(d);
                }
            }
            let (bounds, peaks) = self.bounds_for(&p).map_err(|d| d.at(&file))?;
            if p.steps.values().any(|s| {
                matches!(s.wait, Some(Wait::Field(_) | Wait::Instant(_)))
                    || s.kind == Kind::Call && dated.contains(&s.reference)
            }) {
                dated.insert(key.clone());
            }
            let exclusive = self.exclusive_for(&p).map_err(|d| d.at(&file))?;
            let requirements = self.requirements_for(&p)?;
            let start_inputs = self.start_inputs(&p).map_err(|d| d.at(&file))?;
            let c = self.composition.as_mut().unwrap();
            c.start_inputs.insert(key.clone(), start_inputs);
            c.requirements.insert(key.clone(), requirements);
            c.bounds.insert(key.clone(), bounds);
            c.operation_peaks.insert(key.clone(), peaks);
            c.exclusive.insert(key.clone(), exclusive);
            c.products.insert(key.clone(), products);
            c.returns.insert(key.clone(), outputs);
            self.processes.insert(key, p);
        }
        // A callable has no independent deadline. Only apply the reporting
        // horizon once all uses have composed its checked finite costs.
        let c = self.composition.as_mut().unwrap();
        for id in dated {
            c.bounds.get_mut(&id).unwrap().duration_seconds = c.horizon_seconds(&id);
        }
        self.repeat_authority()
    }
}
