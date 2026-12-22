// SPDX-License-Identifier: Apache-2.0

//! The condition forms BReg v0.60.x sealed, read as the shared predicate grammar.
//!
//! A package keeps its sources and its compiled model exactly as the release
//! that sealed them wrote them. v0.60.x had one form per place a condition was
//! written. This module rewrites each of them to the one form this release
//! reads, so an upgrade can plan from the active v0.60.x package. Only the
//! readers of sealed packages call it: an authored project that still writes an
//! old form is refused with the replacement to write.
//!
//! Every function leaves a value it does not recognize as it is, and the typed
//! decode that follows refuses it.

use std::collections::BTreeMap;
#[cfg(any(feature = "runtime", feature = "tooling"))]
use std::collections::BTreeSet;

use registry_platform_predicate::PredicateExpr;
use serde_json::{json, Map, Value};

#[cfg(feature = "runtime")]
use crate::contract::{RegistryModule, RegistryProject};
#[cfg(feature = "runtime")]
use crate::logical_names::default_api_name;

type Members = Map<String, Value>;

/// Rewrite the conditions in one sealed project or module document, before its
/// typed decode. Returns whether any was rewritten. [`take_populations`]
/// covers the statistical datasets.
pub(crate) fn rewrite_sources(document: &mut Value) -> bool {
    let mut rewritten = false;
    for collection in ["recordTypes", "extendRecordTypes"] {
        for record_type in values_mut(document, collection) {
            rewritten |= rewrite_record_type(record_type);
            for timer in values_mut(record_type, "timers") {
                rewritten |= rewrite_member(timer, "when", timer_equalities);
            }
        }
    }
    for action in values_mut(document, "actions") {
        let Some(guards) = action.get_mut("commitGuards") else {
            continue;
        };
        for guard in values_mut(guards, "targets") {
            rewritten |= guard.as_object_mut().is_some_and(rewrite_guard);
        }
        for guard in values_mut(guards, "evidence") {
            rewritten |= guard
                .as_object_mut()
                .is_some_and(|guard| rewrite_requires(guard, evidence_test).is_some());
        }
    }
    rewritten
}

/// The members of each condition in one sealed module document as v0.60.x
/// serialized them, by the pointer of the object that holds them. A module lock
/// covers that serialization, its unset members included, so this reads the
/// document before [`rewrite_sources`] does.
#[cfg(feature = "tooling")]
pub(crate) fn sealed_conditions(document: &Value) -> BTreeMap<String, Value> {
    let mut sealed = BTreeMap::new();
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (record_type, pointer) in entries(document, "", collection) {
            for member in ["constraints", "disclosureConditions", "timers"] {
                for (holder, pointer) in entries(record_type, &pointer, member) {
                    if let Some(when) = holder.get("when") {
                        sealed.insert(pointer, json!({ "when": when }));
                    }
                }
            }
            for (hook, pointer) in entries(record_type, &pointer, "hooks") {
                if let Some(when) = hook.get("when") {
                    sealed.insert(pointer, json!({ "when": sealed_hook_condition(when) }));
                }
            }
        }
    }
    for (action, pointer) in entries(document, "", "actions") {
        let Some(guards) = action.get("commitGuards") else {
            continue;
        };
        let pointer = format!("{pointer}/commitGuards");
        for (guard, pointer) in entries(guards, &pointer, "targets") {
            sealed.insert(pointer, sealed_guard(guard));
        }
        for (guard, pointer) in entries(guards, &pointer, "evidence") {
            let requires = guard.get("requires").cloned().unwrap_or_else(|| json!([]));
            sealed.insert(pointer, json!({ "requires": requires }));
        }
    }
    sealed
}

/// Put the conditions of [`sealed_conditions`] back into the serialization of
/// the rewritten module. `None` when the module no longer holds one of them.
#[cfg(all(feature = "tooling", feature = "runtime"))]
pub(crate) fn restore_sealed_conditions(
    module: &mut Value,
    sealed: &BTreeMap<String, Value>,
) -> Option<()> {
    for (pointer, members) in sealed {
        let holder = module.pointer_mut(pointer)?.as_object_mut()?;
        for current in ["when", "activeOnly"] {
            holder.remove(current);
        }
        for (member, value) in members.as_object()? {
            holder.insert(member.clone(), value.clone());
        }
    }
    Some(())
}

#[cfg(feature = "tooling")]
fn sealed_hook_condition(when: &Value) -> Value {
    let sorted = |member: &str| {
        when.get(member)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>()
    };
    let equals = |member: &str| when.get(member).cloned().unwrap_or_else(|| json!({}));
    let mut sealed = json!({
        "type": "fields",
        "changed": sorted("changed"),
        "beforeEquals": equals("beforeEquals"),
        "afterEquals": equals("afterEquals"),
    });
    for member in ["changedAny", "beforeIsNull", "afterIsNull"] {
        let fields = sorted(member);
        if !fields.is_empty() {
            sealed[member] = json!(fields);
        }
    }
    sealed
}

#[cfg(feature = "tooling")]
fn sealed_guard(guard: &Value) -> Value {
    let mut sealed = json!({
        "field": "", "revision": null, "atLeast": null, "atMost": null, "currentDate": null,
    });
    for (member, value) in guard.as_object().into_iter().flatten() {
        let unset = match member.as_str() {
            "currentDateOffsetDays" | "currentDateOffsetMonths" => value.as_i64() == Some(0),
            "isNull" => value.as_bool() == Some(false),
            _ => false,
        };
        if !unset {
            sealed[member] = value.clone();
        }
    }
    sealed
}

/// Put the `populations` of [`take_populations`] back in the decoded project,
/// naming their fields by ID. The API name a field answers to is declared
/// wherever the field is, in the project or a module.
#[cfg(feature = "runtime")]
pub(crate) fn resolve_population_fields(
    project: &mut RegistryProject,
    modules: &[RegistryModule],
    populations: &BTreeMap<String, PredicateExpr>,
) {
    let mut api_names = BTreeMap::<&str, BTreeMap<String, String>>::new();
    let entities = project
        .entities
        .iter()
        .chain(modules.iter().flat_map(|module| &module.entities))
        .map(|entity| (entity.id.as_str(), &entity.fields));
    let extensions = modules
        .iter()
        .flat_map(|module| &module.extend_entities)
        .map(|extension| (extension.entity.as_str(), &extension.fields));
    for (entity, fields) in entities.chain(extensions) {
        api_names
            .entry(entity)
            .or_default()
            .extend(fields.iter().map(|field| {
                let api_name = field
                    .api_name
                    .clone()
                    .unwrap_or_else(|| default_api_name(&field.id));
                (api_name, field.id.clone())
            }));
    }
    for dataset in &mut project.statistical_datasets {
        let Some(population) = populations.get(dataset.id.as_str()) else {
            continue;
        };
        dataset.population.clone_from(population);
        if let Some(names) = api_names.get(dataset.record_type.as_str()) {
            rename_subjects(&mut dataset.population, names);
        }
    }
}

/// Take the statistical dataset populations written as filter text out of a
/// sealed project document, by dataset ID.
///
/// v0.60.x accepted the string functions of `$filter` in a population. The
/// typed decode refuses them, as it must for an authored project, so each text
/// leaves an empty predicate behind and [`resolve_population_fields`] puts the
/// parsed one back. It also names the fields by ID there, because filter text
/// uses API names and a module can declare the field.
pub(crate) fn take_populations(document: &mut Value) -> BTreeMap<String, PredicateExpr> {
    let Some(datasets) = document
        .get_mut("statisticalDatasets")
        .and_then(Value::as_object_mut)
    else {
        return BTreeMap::new();
    };
    datasets
        .iter_mut()
        .filter_map(|(id, dataset)| {
            let population = population_predicate(dataset.get("population")?.as_str()?)?;
            dataset["population"] = json!(PredicateExpr::AllOf(Vec::new()));
            Some((id.clone(), population))
        })
        .collect()
}

/// Rewrite the conditions of a compiled governed model, before its typed
/// decode. `actions` is the compiled Action inventory, which a package also
/// seals as a file of its own.
#[cfg(feature = "runtime")]
pub(crate) fn rewrite_compiled_model(
    record_types: Option<&mut Value>,
    statistical_datasets: Option<&mut Value>,
    actions: Option<&mut Value>,
) {
    let mut fields = CompiledFields::default();
    if let Some(record_types) = record_types.and_then(Value::as_object_mut) {
        for (id, record_type) in record_types {
            fields.read(id, record_type);
            rewrite_record_type(record_type);
            for timer in values_mut(record_type, "timers") {
                rewrite_compiled_timer(timer, fields.of(id));
            }
        }
    }
    for dataset in statistical_datasets
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(Map::values_mut)
    {
        let Some(mut population) = dataset
            .get("population")
            .and_then(Value::as_str)
            .and_then(population_predicate)
        else {
            continue;
        };
        if let Some(names) = dataset
            .get("unitEntityId")
            .and_then(Value::as_str)
            .and_then(|id| fields.api_names.get(id))
        {
            rename_subjects(&mut population, names);
        }
        dataset["population"] = json!(population);
    }
    if let Some(actions) = actions {
        rewrite_compiled_actions(actions, &fields);
    }
}

/// Rewrite the hook conditions a compiled delivery inventory repeats.
#[cfg(feature = "runtime")]
pub(crate) fn rewrite_compiled_deliveries(inventory: &mut Value) {
    for delivery in values_mut(inventory, "deliveries") {
        rewrite_member(delivery, "when", hook_condition);
    }
}

/// The field facts of a compiled model that a rewritten condition carries.
#[cfg(feature = "runtime")]
#[derive(Default)]
pub(crate) struct CompiledFields {
    types: BTreeMap<String, BTreeMap<String, Value>>,
    api_names: BTreeMap<String, BTreeMap<String, String>>,
}

#[cfg(feature = "runtime")]
impl CompiledFields {
    pub(crate) fn of_record_types(record_types: &Value) -> Self {
        let mut fields = Self::default();
        for (id, record_type) in record_types.as_object().into_iter().flatten() {
            fields.read(id, record_type);
        }
        fields
    }

    fn read(&mut self, id: &str, record_type: &Value) {
        let types = self.types.entry(id.to_owned()).or_default();
        for (field, definition) in record_type
            .get("fields")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let Some(field_type) = definition.get("fieldType") {
                types.insert(field.clone(), field_type.clone());
            }
        }
        let api_names = self.api_names.entry(id.to_owned()).or_default();
        for field in record_type
            .get("storedFields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(api_name), Some(id)) = (
                field.get("apiName").and_then(Value::as_str),
                field.get("id").and_then(Value::as_str),
            ) {
                api_names.insert(api_name.to_owned(), id.to_owned());
            }
        }
    }

    fn of(&self, record_type: &str) -> Option<&BTreeMap<String, Value>> {
        self.types.get(record_type)
    }
}

/// Rewrite the guards and Evidence rules of a compiled Action inventory.
#[cfg(feature = "runtime")]
pub(crate) fn rewrite_compiled_actions(actions: &mut Value, fields: &CompiledFields) {
    for action in values_mut(actions, "actions") {
        for guard in values_mut(action, "requires") {
            let Some(guard) = guard.as_object_mut() else {
                continue;
            };
            let field = guard.get("field").cloned();
            if !rewrite_guard(guard) || !guard.contains_key("when") {
                continue;
            }
            let (Some(Value::String(field)), Some(record_type)) =
                (field, guard.get("recordType").and_then(Value::as_str))
            else {
                continue;
            };
            if let Some(field_type) = fields.of(record_type).and_then(|types| types.get(&field)) {
                guard.insert("fieldTypes".to_owned(), json!({ field: field_type }));
            }
        }
        for guard in values_mut(action, "commitEvidence") {
            let Some(guard) = guard.as_object_mut() else {
                continue;
            };
            let Some(requirements) = rewrite_requires(guard, compiled_evidence_test) else {
                continue;
            };
            let mut inputs = BTreeSet::new();
            let mut output_types = Members::new();
            for requirement in &requirements {
                if let Some(input) = requirement
                    .pointer("/expected/input")
                    .and_then(Value::as_str)
                {
                    inputs.insert(input.to_owned());
                }
                let output = requirement.get("output").and_then(Value::as_str);
                if let Some((output, form)) =
                    output.and_then(|output| Some((output, evidence_output_form(guard, output)?)))
                {
                    output_types.insert(output.to_owned(), form);
                }
            }
            if !output_types.is_empty() {
                guard.insert("whenOutputTypes".to_owned(), Value::Object(output_types));
            }
            if !inputs.is_empty() {
                guard.insert("whenInputIds".to_owned(), json!(inputs));
            }
        }
    }
}

/// The predicate type of a scalar output of the reviewed Evidence contract.
#[cfg(feature = "runtime")]
fn evidence_output_form(guard: &Members, output: &str) -> Option<Value> {
    let form = guard
        .get("capability")?
        .pointer("/definition/concepts")?
        .as_array()?
        .iter()
        .find(|concept| concept.get("handle").and_then(Value::as_str) == Some(output))?
        .pointer("/form/type")?
        .as_str()?;
    match form {
        "boolean" | "string" => Some(json!(form)),
        "integer" => Some(json!("int64")),
        _ => None,
    }
}

/// The conditions a Record type writes in the same form in its source and in
/// its compiled model.
fn rewrite_record_type(record_type: &mut Value) -> bool {
    let mut rewritten = false;
    for constraint in values_mut(record_type, "constraints") {
        rewritten |= constraint.as_object_mut().is_some_and(rewrite_unique);
    }
    for condition in values_mut(record_type, "disclosureConditions") {
        rewritten |= rewrite_member(condition, "when", |when| {
            conjunction(
                when.as_array()?
                    .iter()
                    .map(tagged_test)
                    .collect::<Option<_>>()?,
            )
        });
    }
    for hook in values_mut(record_type, "hooks") {
        rewritten |= rewrite_member(hook, "when", hook_condition);
    }
    rewritten
}

fn rewrite_unique(constraint: &mut Members) -> bool {
    if constraint.get("type").and_then(Value::as_str) != Some("unique") {
        return false;
    }
    let Some(predicates) = constraint.get("when").and_then(Value::as_array) else {
        return false;
    };
    let (lifecycle, fields): (Vec<_>, Vec<_>) = predicates.iter().partition(|predicate| {
        predicate.get("type").and_then(Value::as_str) == Some("active-lifecycle")
    });
    let Some(tests) = fields
        .into_iter()
        .map(tagged_test)
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let active_only = !lifecycle.is_empty();
    constraint.remove("when");
    if active_only {
        constraint.insert("activeOnly".to_owned(), Value::Bool(true));
    }
    if let Some(when) = conjunction(tests) {
        // The compiler stores a unique condition in canonical order.
        let canonical = serde_json::from_value::<PredicateExpr>(when.clone())
            .map_or(when, |when| json!(when.canonicalized()));
        constraint.insert("when".to_owned(), canonical);
    }
    true
}

/// `{type: field-equals, field: a, value: 1}` and its siblings.
fn tagged_test(predicate: &Value) -> Option<Value> {
    let field = predicate.get("field")?;
    Some(match predicate.get("type")?.as_str()? {
        "field-equals" => json!({ "field": field, "equals": predicate.get("value")? }),
        "field-in" => json!({ "field": field, "in": predicate.get("values")? }),
        "field-is-null" => json!({ "field": field, "isNull": true }),
        "field-is-not-null" => json!({ "field": field, "isNull": false }),
        _ => return None,
    })
}

fn hook_condition(when: &Value) -> Option<Value> {
    let when = when.as_object()?;
    if when.get("type")?.as_str()? != "fields" {
        return None;
    }
    let mut condition = Members::new();
    for changed in ["changed", "changedAny"] {
        if let Some(fields) = when.get(changed).filter(|fields| !is_empty(fields)) {
            condition.insert(changed.to_owned(), fields.clone());
        }
    }
    for (side, equals, is_null) in [
        ("before", "beforeEquals", "beforeIsNull"),
        ("after", "afterEquals", "afterIsNull"),
    ] {
        let mut tests = equalities(when.get(equals));
        tests.extend(
            when.get(is_null)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|field| json!({ "field": field, "isNull": true })),
        );
        if let Some(predicate) = conjunction(tests) {
            condition.insert(side.to_owned(), predicate);
        }
    }
    Some(Value::Object(condition))
}

fn timer_equalities(when: &Value) -> Option<Value> {
    if when.get("type")?.as_str()? != "fields" {
        return None;
    }
    conjunction(equalities(when.get("equals")))
}

#[cfg(feature = "runtime")]
fn rewrite_compiled_timer(timer: &mut Value, types: Option<&BTreeMap<String, Value>>) {
    rewrite_member(timer, "when", |when| {
        let equals = when.get("equals")?;
        let expr = conjunction(equalities(Some(equals)))?;
        let field_types: Members = equals
            .as_object()?
            .keys()
            .filter_map(|field| Some((field.clone(), types?.get(field)?.clone())))
            .collect();
        Some(json!({ "expr": expr, "fieldTypes": field_types }))
    });
}

/// Rewrite one commit guard. The source and the compiled model spell the input
/// comparisons differently, and the compiled model writes an absent bound as
/// `null` and a null check as `equals: null`.
fn rewrite_guard(guard: &mut Members) -> bool {
    const MEMBERS: [&str; 14] = [
        "field",
        "equals",
        "isNull",
        "equalsFromInput",
        "equalsInput",
        "atLeast",
        "atMost",
        "atLeastFromInput",
        "atLeastInput",
        "atMostFromInput",
        "atMostInput",
        "currentDate",
        "currentDateOffsetDays",
        "currentDateOffsetMonths",
    ];
    if !guard.contains_key("field") && !guard.contains_key("atLeast") {
        return false;
    }
    let field = guard.get("field").and_then(Value::as_str).unwrap_or("");
    let when = if field.is_empty() {
        None
    } else {
        let Some(when) = guard_test(field, guard) else {
            return false;
        };
        Some(when)
    };
    for member in MEMBERS {
        guard.remove(member);
    }
    if let Some(when) = when {
        guard.insert("when".to_owned(), when);
    }
    true
}

fn guard_test(field: &str, guard: &Members) -> Option<Value> {
    let bound = |member: &str| guard.get(member).filter(|value| !value.is_null());
    if bound("isNull").and_then(Value::as_bool) == Some(true)
        || guard.get("equals").is_some_and(Value::is_null)
    {
        return Some(json!({ "field": field, "isNull": true }));
    }
    for (member, operator) in [
        ("equals", "equals"),
        ("atLeast", "atLeast"),
        ("atMost", "atMost"),
    ] {
        if let Some(value) = bound(member) {
            return Some(json!({ "field": field, operator: value }));
        }
    }
    for (member, operator) in [
        ("equalsFromInput", "equals"),
        ("equalsInput", "equals"),
        ("atLeastFromInput", "atLeast"),
        ("atLeastInput", "atLeast"),
        ("atMostFromInput", "atMost"),
        ("atMostInput", "atMost"),
    ] {
        if let Some(input) = bound(member) {
            return Some(json!({ "field": field, operator: { "input": input } }));
        }
    }
    let operator = match bound("currentDate")?.as_str()? {
        "on-or-after" => "atLeast",
        "on-or-before" => "atMost",
        _ => return None,
    };
    let mut today = Members::new();
    for (member, offset) in [
        ("currentDateOffsetDays", "offsetDays"),
        ("currentDateOffsetMonths", "offsetMonths"),
    ] {
        if let Some(value) = bound(member).filter(|value| value.as_i64() != Some(0)) {
            today.insert(offset.to_owned(), value.clone());
        }
    }
    Some(json!({ "field": field, operator: { "today": today } }))
}

/// Replace an Evidence rule's `requires` list with one `when`. Returns the
/// replaced requirements.
fn rewrite_requires(guard: &mut Members, test: fn(&Value) -> Option<Value>) -> Option<Vec<Value>> {
    let requirements = guard.get("requires")?.as_array()?.clone();
    let tests = requirements.iter().map(test).collect::<Option<Vec<_>>>()?;
    guard.remove("requires");
    if let Some(when) = conjunction(tests) {
        guard.insert("when".to_owned(), when);
    }
    Some(requirements)
}

fn evidence_test(requirement: &Value) -> Option<Value> {
    let output = requirement.get("output")?;
    let bound = |member: &str| requirement.get(member).filter(|value| !value.is_null());
    for operator in ["equals", "atLeast", "atMost"] {
        if let Some(value) = bound(operator) {
            return Some(json!({ "output": output, operator: value }));
        }
    }
    let input = bound("equalsFromInput")?;
    Some(json!({ "output": output, "equals": { "input": input } }))
}

#[cfg(feature = "runtime")]
fn compiled_evidence_test(requirement: &Value) -> Option<Value> {
    let output = requirement.get("output")?;
    let expected = requirement.get("expected")?;
    let (operator, operand) = match expected.get("kind")?.as_str()? {
        "literal" => ("equals", expected.get("value")?.clone()),
        "from-input" => ("equals", json!({ "input": expected.get("input")? })),
        "at-least" => ("atLeast", expected.get("value")?.clone()),
        "at-most" => ("atMost", expected.get("value")?.clone()),
        _ => return None,
    };
    Some(json!({ "output": output, operator: operand }))
}

fn population_predicate(filter: &str) -> Option<PredicateExpr> {
    registry_platform_predicate::parse_filter(filter).ok()
}

#[cfg(feature = "runtime")]
fn rename_subjects(expr: &mut PredicateExpr, names: &BTreeMap<String, String>) {
    match expr {
        PredicateExpr::AllOf(items) | PredicateExpr::AnyOf(items) => {
            for item in items {
                rename_subjects(item, names);
            }
        }
        PredicateExpr::Not(inner) => rename_subjects(inner, names),
        PredicateExpr::Test(test) => {
            if let Some(id) = names.get(&test.subject) {
                test.subject.clone_from(id);
            }
        }
    }
}

fn equalities(equals: Option<&Value>) -> Vec<Value> {
    equals
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(field, value)| json!({ "field": field, "equals": value }))
        .collect()
}

/// One test stands alone, several are combined under `allOf`.
fn conjunction(mut tests: Vec<Value>) -> Option<Value> {
    match tests.len() {
        0 => None,
        1 => tests.pop(),
        _ => Some(json!({ "allOf": tests })),
    }
}

fn is_empty(value: &Value) -> bool {
    value.as_array().is_some_and(Vec::is_empty)
}

fn rewrite_member(
    value: &mut Value,
    member: &str,
    rewrite: impl FnOnce(&Value) -> Option<Value>,
) -> bool {
    let Some(target) = value.get_mut(member) else {
        return false;
    };
    let Some(rewritten) = rewrite(target) else {
        return false;
    };
    *target = rewritten;
    true
}

/// The entries of a map or list member with their JSON pointers.
#[cfg(feature = "tooling")]
fn entries<'a>(
    parent: &'a Value,
    pointer: &str,
    member: &str,
) -> impl Iterator<Item = (&'a Value, String)> {
    let base = format!("{pointer}/{member}");
    let collection = parent.get(member);
    let mapped = collection
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(key, value)| (value, key.clone()));
    let listed = collection
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(index, value)| (value, index.to_string()));
    mapped
        .chain(listed)
        .map(move |(value, key)| (value, format!("{base}/{key}")))
}

/// The entries of a collection written as a list or as a mapping by ID.
fn values_mut<'a>(value: &'a mut Value, member: &str) -> Vec<&'a mut Value> {
    match value.get_mut(member) {
        Some(Value::Array(items)) => items.iter_mut().collect(),
        Some(Value::Object(entries)) => entries.values_mut().collect(),
        _ => Vec::new(),
    }
}
