// SPDX-License-Identifier: Apache-2.0
//! Bounded local projections and maps. A completed owner observation is the
//! only input to a collection operation. No calls, implicit fan-out or I/O.
use crate::{
    check::available,
    fields::{field_name, local, validate},
    problem,
    xml::{attr, children, mapping, reject, shape},
    Basis, Checked, Field, Fields, Index, Mapping, Plan, Process, Progress, Step, Type,
};
use registry_platform_yaml::BoundedU32;
use roxmltree::Node;
use serde::Serialize;
use serde_json::{json, Value};

// An authored field begins with a lowercase letter. This reserved key keeps
// the collection edge visible to receipt traversal and report consumers.
const ITEMS_INPUT: &str = "$items";

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Local {
    Prepare(Index<Transform>),
    Each {
        item: String,
        output: String,
        maximum_items: u32,
        maximum_bytes: u32,
        columns: Index<String>,
        projections: Index<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum Transform {
    Project(String),
    Count(String, Option<Predicate>),
    Any(String, Predicate),
    Filter(String, Predicate, Vec<String>),
}
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Predicate {
    field: String,
    equals: Mapping,
}
fn bad(id: &str) -> crate::Diagnostic {
    problem(
        "local.invalid",
        id,
        "The local operation has an incompatible source, predicate or bound.",
        "Use a complete, bounded selection and map available fields of the declared type.",
    )
}
fn name<'a>(n: Node<'a, '_>, key: &str) -> Checked<&'a str> {
    attr(n, key).and_then(|s| if field_name(s) { Ok(s) } else { Err(reject(n)) })
}
fn predicate(n: Node<'_, '_>) -> Checked<Predicate> {
    let equals = match (n.attribute("equalsInput"), n.attribute("value")) {
        (Some(_), None) => Mapping::From(name(n, "equalsInput")?.into()),
        (None, Some(v)) if v.len() <= 4096 => Mapping::Value(v.into()),
        _ => return Err(reject(n)),
    };
    Ok(Predicate {
        field: name(n, "field")?.into(),
        equals,
    })
}
fn prepare(node: Node<'_, '_>, step: &mut Step) -> Checked<Local> {
    shape(node, &[], &["input", "project", "count", "filter", "any"])?;
    let mut ops = Index::new();
    for n in children(node) {
        let key = name(n, "name")?;
        let kind = n.tag_name().name();
        let op = match kind {
            "input" => {
                mapping(n, step)?;
                continue;
            }
            "project" => {
                shape(n, &["name", "from"], &[])?;
                Transform::Project(name(n, "from")?.into())
            }
            _ => {
                shape(
                    n,
                    &["name", "items", "field", "value", "equalsInput"],
                    if kind == "filter" { &["keep"] } else { &[] },
                )?;
                let list = name(n, "items")?.into();
                match kind {
                    "any" => Transform::Any(list, predicate(n)?),
                    "filter" => {
                        let mut keep = vec![];
                        for k in children(n) {
                            shape(k, &["name"], &[])?;
                            let field = name(k, "name")?.to_owned();
                            if keep.contains(&field) {
                                return Err(reject(k));
                            }
                            keep.push(field)
                        }
                        if keep.is_empty() {
                            return Err(reject(n));
                        }
                        Transform::Filter(list, predicate(n)?, keep)
                    }
                    "count" if n.attributes().len() == 2 => Transform::Count(list, None),
                    "count" => Transform::Count(list, Some(predicate(n)?)),
                    _ => return Err(reject(n)),
                }
            }
        };
        if ops.insert(key.into(), op).is_some() {
            return Err(reject(n));
        }
    }
    if ops.is_empty() || ops.len() > 128 || step.inputs.len() > 128 {
        return Err(reject(node));
    }
    Ok(Local::Prepare(ops))
}

pub(crate) fn parse(ext: Node<'_, '_>, step: &mut Step) -> Checked<()> {
    shape(ext, &[], &["prepare", "each"])?;
    let n = children(ext).next().ok_or_else(|| reject(ext))?;
    if children(ext).count() != 1 {
        return Err(reject(ext));
    }
    if n.tag_name().name() == "prepare" {
        step.local = Some(prepare(n, step)?);
        return Ok(());
    }
    shape(
        n,
        &["items", "item", "output", "maxItems", "maxBytes"],
        &["input", "prepare", "decision"],
    )?;
    let list = attr(n, "items")?;
    let item = attr(n, "item")?;
    if !local(item)
        || item == "outer"
        || !list
            .split_once('.')
            .is_some_and(|(a, b)| local(a) && field_name(b))
    {
        return Err(reject(n));
    }
    let bound = |key, limit| {
        let s = attr(n, key)?;
        s.parse::<u32>()
            .ok()
            .filter(|v| (1..=limit).contains(v) && v.to_string() == s)
            .ok_or_else(|| reject(n))
    };
    step.inputs
        .insert(ITEMS_INPUT.into(), Mapping::From(list.into()));
    let mut bodies = children(n).filter(|c| c.tag_name().name() != "input");
    let body = bodies.next().ok_or_else(|| reject(n))?;
    if bodies.next().is_some() {
        return Err(reject(n));
    }
    for arg in children(n).filter(|c| c.tag_name().name() == "input") {
        mapping(arg, step)?;
    }
    let mut columns = Index::new();
    let mut projections = Index::new();
    let decision = body.tag_name().name() == "decision";
    if decision {
        shape(body, &["ref"], &["input"])?;
        let key = attr(body, "ref")?;
        if !local(key) {
            return Err(reject(body));
        }
        step.reference = key.into();
    } else {
        shape(body, &[], &["input", "project"])?;
    }
    for c in children(body) {
        shape(c, &["name", "from"], &[])?;
        let id = name(c, "name")?.to_owned();
        if c.tag_name().name() == "project" {
            if projections.insert(id, name(c, "from")?.into()).is_some() {
                return Err(reject(c));
            }
        } else {
            let source = attr(c, "from")?;
            if !source
                .split_once('.')
                .is_some_and(|(a, b)| (a == item || a == "outer") && field_name(b))
                || columns.insert(id, source.into()).is_some()
            {
                return Err(reject(c));
            }
        }
    }
    if !decision && projections.is_empty() || columns.len() > 128 || projections.len() > 128 {
        return Err(reject(body));
    }
    step.local = Some(Local::Each {
        item: item.into(),
        output: name(n, "output")?.into(),
        maximum_items: bound("maxItems", 10000)?,
        maximum_bytes: bound("maxBytes", 1048576)?,
        columns,
        projections,
    });
    Ok(())
}

impl Predicate {
    fn check(&self, row: &Fields, inputs: &Fields) -> Option<bool> {
        let f = row.get(&self.field)?;
        if f.optional {
            return None;
        }
        let proposed = match &self.equals {
            Mapping::From(k) => {
                let other = inputs.get(k)?;
                let mut domain = f.clone();
                domain.basis = Basis::Proposed;
                if !domain.accepts_type(other) || other.optional {
                    return None;
                }
                other.basis == Basis::Proposed
            }
            Mapping::Value(s) => {
                if f.kind == Type::Reference {
                    return None;
                }
                let mut criterion = f.clone();
                criterion.constant = true;
                criterion.literal(s)?;
                false
            }
        };
        Some(proposed || f.basis == Basis::Proposed)
    }
}
fn derived(proposed: bool) -> Basis {
    if proposed {
        Basis::Proposed
    } else {
        Basis::Derived
    }
}
fn infer(plan: &Plan, process: &Process, step: &Step, inputs: &Fields) -> Option<Fields> {
    let mut outputs = Fields::new();
    match step.local.as_ref()? {
        Local::Prepare(ops) => {
            if inputs
                .values()
                .filter(|f| f.kind == Type::Collection)
                .count()
                > 1
            {
                return None;
            }
            for (key, op) in ops {
                let (list, pred) = match op {
                    Transform::Project(src) => {
                        let mut field = inputs.get(src)?.clone();
                        field.on = Default::default();
                        outputs.insert(key.clone(), field);
                        continue;
                    }
                    Transform::Count(s, p) => (s, p.as_ref()),
                    Transform::Any(s, p) | Transform::Filter(s, p, _) => (s, Some(p)),
                };
                let source = inputs.get(list)?;
                if source.optional {
                    return None;
                }
                let row = source.items.as_ref()?;
                let basis = derived(
                    match pred {
                        Some(p) => p.check(row, inputs)?,
                        None => false,
                    } || source.basis == Basis::Proposed,
                );
                let out = match op {
                    Transform::Count(..) => Field {
                        kind: Type::Integer,
                        minimum: Some(0),
                        maximum: Some(source.maximum_items?.get().into()),
                        basis,
                        ..Default::default()
                    },
                    Transform::Any(..) => Field {
                        kind: Type::Boolean,
                        basis,
                        ..Default::default()
                    },
                    Transform::Filter(_, _, keep) => {
                        let mut selected = Fields::new();
                        for k in keep {
                            selected.insert(k.clone(), row.get(k)?.clone());
                        }
                        let mut out = source.clone();
                        out.on = Default::default();
                        out.items = Some(selected);
                        out.basis = basis;
                        out.identity = out.identity.filter(|key| keep.contains(key));
                        out
                    }
                    _ => return None,
                };
                outputs.insert(key.clone(), out);
            }
        }
        Local::Each {
            item,
            output,
            maximum_items,
            maximum_bytes,
            columns,
            projections,
        } => {
            let source = inputs.get(ITEMS_INPUT)?;
            let row = source.items.as_ref()?;
            if process.steps.contains_key(item)
                || source.optional
                || source.maximum_items?.get() > *maximum_items
                || source.maximum_bytes?.get() > *maximum_bytes
                || inputs
                    .iter()
                    .any(|(k, f)| k != ITEMS_INPUT && f.kind == Type::Collection)
            {
                return None;
            }
            let mut fields = Fields::new();
            for (key, path) in columns {
                let (scope, k) = path.split_once('.')?;
                let mut field = if scope == item {
                    row.get(k)?
                } else {
                    inputs.get(k)?
                }
                .clone();
                field.on = Default::default();
                field.publish = false;
                if source.basis == Basis::Proposed {
                    field.basis = Basis::Proposed;
                }
                fields.insert(key.clone(), field);
            }
            let mut result = Fields::new();
            if !step.reference.is_empty() {
                let d = plan.decisions.get(&step.reference)?;
                if d.inputs.len() != fields.len()
                    || !d.inputs.iter().all(|(k, ty)| {
                        fields.get(k).is_some_and(|f| {
                            f.kind == *ty && matches!(f.basis, Basis::Confirmed | Basis::Derived)
                        })
                    })
                {
                    return None;
                }
                let mut out = d.prove(&fields).ok()?;
                out.publish = false;
                result.insert(d.output.clone(), out);
            } else {
                for (id, key) in projections {
                    result.insert(id.clone(), fields.get(key)?.clone());
                }
            }
            if crate::work::list_bound(&result, source.maximum_items?.get())
                > u64::from(*maximum_bytes)
            {
                return None;
            }
            let basis = derived(
                source.basis == Basis::Proposed
                    || fields.values().any(|f| f.basis == Basis::Proposed),
            );
            outputs.insert(
                output.clone(),
                Field {
                    kind: Type::Collection,
                    items: Some(result),
                    maximum_items: source.maximum_items,
                    maximum_bytes: Some(BoundedU32::new(*maximum_bytes).ok()?),
                    basis,
                    ..Default::default()
                },
            );
        }
    }
    Some(outputs)
}

pub(crate) fn check(plan: &Plan, p: &Process, step: &Step, state: &Fields) -> Checked<Fields> {
    let error = || bad(&step.id);
    let inputs = step
        .inputs
        .iter()
        .map(|(key, m)| {
            let field = m
                .source()
                .and_then(|s| available(state, s))
                .ok_or_else(error)?;
            Ok((key.clone(), field.clone()))
        })
        .collect::<Checked<Fields>>()?;
    infer(plan, p, step, &inputs).ok_or_else(error)
}

pub(crate) fn execute(
    plan: &Plan,
    step: &Step,
    observed: &Index<Value>,
    progress: &mut Progress,
) -> Checked<Index<Value>> {
    let error = || bad(&step.id);
    let inputs = step
        .inputs
        .iter()
        .filter_map(|(k, m)| Some((k.as_str(), observed.get(m.source()?)?)))
        .collect::<IndexRef<'_>>();
    let mut outputs = Index::new();
    match step.local.as_ref().ok_or_else(error)? {
        Local::Prepare(ops) => {
            for (key, op) in ops {
                let (list, pred) = match op {
                    Transform::Project(src) => {
                        if let Some(value) = inputs.get(src.as_str()) {
                            outputs.insert(key.clone(), (*value).clone());
                        }
                        continue;
                    }
                    Transform::Count(s, p) => (s, p.as_ref()),
                    Transform::Any(s, p) | Transform::Filter(s, p, _) => (s, Some(p)),
                };
                let items = inputs
                    .get(list.as_str())
                    .and_then(|v| v.as_array())
                    .ok_or_else(error)?;
                let mut count = 0;
                let mut selected = Vec::new();
                for row in items {
                    if let Some(pred) = pred {
                        let lhs = row.get(&pred.field).ok_or_else(error)?;
                        let matches = match &pred.equals {
                            Mapping::From(k) => lhs == *inputs.get(k.as_str()).ok_or_else(error)?,
                            Mapping::Value(s) => match lhs {
                                Value::String(text) => text == s,
                                Value::Bool(b) => s == &b.to_string(),
                                Value::Number(n) => s == &n.to_string(),
                                _ => false,
                            },
                        };
                        if !matches {
                            continue;
                        }
                    }
                    count += 1;
                    if let Transform::Filter(_, _, keys) = op {
                        let subset = keys
                            .iter()
                            .filter_map(|k| Some((k.clone(), row.get(k)?.clone())))
                            .collect::<Index<_>>();
                        selected.push(json!(subset));
                    }
                }
                outputs.insert(
                    key.clone(),
                    match op {
                        Transform::Any(..) => json!(count > 0),
                        Transform::Filter(..) => Value::Array(selected),
                        _ => json!(count),
                    },
                );
            }
        }
        Local::Each {
            item,
            output,
            columns,
            projections,
            ..
        } => {
            let rows = inputs
                .get(ITEMS_INPUT)
                .and_then(|v| v.as_array())
                .ok_or_else(error)?;
            let mut values = Vec::new();
            for (i, row) in rows.iter().enumerate() {
                let mut args = Index::new();
                for (k, src) in columns {
                    let (scope, field) = src.split_once('.').ok_or_else(error)?;
                    if let Some(value) = if scope == item {
                        row.get(field)
                    } else {
                        inputs.get(field).copied()
                    } {
                        args.insert(k.clone(), value.clone());
                    }
                }
                let value = if step.reference.is_empty() {
                    json!(projections
                        .iter()
                        .filter_map(|(k, src)| Some((k, args.get(src)?)))
                        .collect::<std::collections::BTreeMap<_, _>>())
                } else {
                    let decision = &plan.decisions[&step.reference];
                    let rule = decision
                        .evaluate(&args)
                        .map_err(|_no_unique_rule| bad(&format!("{}[{i}]", step.id)))?;
                    progress
                        .rule
                        .insert(format!("{}[{i}]", step.id), rule.id.clone());
                    json!({(decision.output.clone()):rule.result})
                };
                values.push(value);
            }
            outputs.insert(output.clone(), Value::Array(values));
        }
    }
    validate(&step.local_outputs, &json!(&outputs), &step.id)?;
    Ok(outputs)
}
type IndexRef<'a> = std::collections::BTreeMap<&'a str, &'a Value>;
