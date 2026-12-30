// SPDX-License-Identifier: Apache-2.0
//! Bounded local projections and maps. A completed owner observation is the
//! only input to a collection operation. No calls, implicit fan-out or I/O.
use crate::{
    check::available,
    fields::{field_name, local, validate},
    nested, problem, words,
    xml::{attr, children, mapping, reject, shape},
    Basis, Checked, Field, Fields, Index, Kind, Mapping, Plan, Process, Progress, Step, Type,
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
    #[cfg_attr(feature = "schema", schemars(skip))]
    Script(String),
    Each {
        item: String,
        output: String,
        maximum_items: u32,
        maximum_bytes: u32,
        columns: Index<String>,
        projections: Index<String>,
        #[serde(skip_serializing_if = "Index::is_empty")]
        #[cfg_attr(feature = "schema", schemars(skip))]
        calculations: Index<Transform>,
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
    #[cfg_attr(feature = "schema", schemars(skip))]
    Flatten(Flatten),
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Flatten {
    pub items: String,
    pub child: String,
    pub columns: Index<String>,
    pub maximum_items: u32,
    pub maximum_bytes: u32,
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
fn refused(id: &str, message: &str, fix: &str) -> crate::Diagnostic {
    problem("local.invalid", id, message, fix)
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
fn bound(n: Node<'_, '_>, key: &str, limit: u32) -> Checked<u32> {
    let s = attr(n, key)?;
    s.parse::<u32>()
        .ok()
        .filter(|v| (1..=limit).contains(v) && v.to_string() == s)
        .ok_or_else(|| reject(n))
}

fn selection(n: Node<'_, '_>) -> Checked<Transform> {
    let kind = n.tag_name().name();
    shape(
        n,
        &["name", "items", "field", "value", "equalsInput"],
        if kind == "filter" { &["keep"] } else { &[] },
    )?;
    let list = name(n, "items")?.into();
    Ok(match kind {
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
    })
}

fn flatten(n: Node<'_, '_>) -> Checked<Transform> {
    shape(
        n,
        &["items", "child", "output", "maximumItems", "maximumBytes"],
        &["input"],
    )?;
    let mut columns = Index::new();
    for column in children(n) {
        shape(column, &["name", "from"], &[])?;
        let key = name(column, "name")?;
        if columns
            .insert(key.into(), attr(column, "from")?.to_owned())
            .is_some()
        {
            return Err(reject(column));
        }
    }
    Ok(Transform::Flatten(Flatten {
        items: name(n, "items")?.into(),
        child: name(n, "child")?.into(),
        columns,
        maximum_items: bound(n, "maximumItems", 10000)?,
        maximum_bytes: bound(n, "maximumBytes", 1048576)?,
    }))
}

fn prepare(node: Node<'_, '_>, step: &mut Step, v2: bool) -> Checked<Local> {
    shape(
        node,
        &[],
        &["input", "project", "count", "filter", "any", "flatten"],
    )?;
    let mut ops = Index::new();
    for n in children(node) {
        let kind = n.tag_name().name();
        let key = name(n, if kind == "flatten" { "output" } else { "name" })?;
        let op = match kind {
            "input" => {
                mapping(n, step)?;
                continue;
            }
            "project" => {
                shape(n, &["name", "from"], &[])?;
                Transform::Project(name(n, "from")?.into())
            }
            "flatten" if v2 => flatten(n)?,
            _ => selection(n)?,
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

pub(crate) fn parse(ext: Node<'_, '_>, step: &mut Step, v2: bool) -> Checked<()> {
    shape(ext, &[], &["prepare", "each"])?;
    let n = children(ext).next().ok_or_else(|| reject(ext))?;
    if children(ext).count() != 1 {
        return Err(reject(ext));
    }
    if n.tag_name().name() == "prepare" {
        step.local = Some(prepare(n, step, v2)?);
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
    // Reserved key cannot collide with an authored input. It records the
    // collection edge for receipt traversal, independently of item mappings.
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
    let mut calculations = Index::new();
    let decision = body.tag_name().name() == "decision";
    if decision {
        shape(body, &["ref"], &["input"])?;
        let key = attr(body, "ref")?;
        if !local(key) {
            return Err(reject(body));
        }
        step.reference = key.into();
    } else if v2 {
        shape(body, &[], &["input", "project", "count", "filter", "any"])?;
    } else {
        shape(body, &[], &["input", "project"])?;
    }
    for c in children(body) {
        let id = name(c, "name")?.to_owned();
        if c.tag_name().name() == "input" {
            shape(c, &["name", "from"], &[])?;
            let source = attr(c, "from")?;
            if !source
                .split_once('.')
                .is_some_and(|(a, b)| (a == item || a == "outer") && field_name(b))
                || columns.insert(id, source.into()).is_some()
            {
                return Err(reject(c));
            }
        } else if projections.contains_key(&id) || calculations.contains_key(&id) {
            return Err(reject(c));
        } else if c.tag_name().name() == "project" {
            shape(c, &["name", "from"], &[])?;
            projections.insert(id, name(c, "from")?.into());
        } else {
            calculations.insert(id, selection(c)?);
        }
    }
    let outputs = projections.len() + calculations.len();
    if !decision && outputs == 0 || columns.len() > 128 || outputs > 128 {
        return Err(reject(body));
    }
    step.local = Some(Local::Each {
        item: item.into(),
        output: name(n, "output")?.into(),
        maximum_items: bound(n, "maxItems", 10000)?,
        maximum_bytes: bound(n, "maxBytes", 1048576)?,
        columns,
        projections,
        calculations,
    });
    Ok(())
}

impl Predicate {
    fn check(&self, row: &Fields, inputs: &Fields) -> Option<bool> {
        let f = row.get(&self.field)?;
        if f.optional || f.kind == Type::Collection {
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

impl Transform {
    /// Plain selections operate on a single row set, optionally scoped to the current parent.
    pub(crate) fn selection(&self) -> Option<(&str, Option<&Predicate>)> {
        match self {
            Self::Count(s, p) => Some((s, p.as_ref())),
            Self::Any(s, p) | Self::Filter(s, p, _) => Some((s, Some(p))),
            _ => None,
        }
    }

    fn infer_selection(&self, inputs: &Fields) -> Option<Field> {
        let (list, pred) = self.selection()?;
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
        Some(match self {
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
        })
    }
}

fn one_collection(fields: &Fields) -> bool {
    fields
        .values()
        .filter(|f| f.kind == Type::Collection)
        .count()
        <= 1
}

fn infer_each(
    process: &Process,
    step: &Step,
    inputs: &Fields,
    decide: impl FnOnce(&Fields) -> Option<Fields>,
) -> Option<Fields> {
    let mut outputs = Fields::new();
    let Local::Each {
        item,
        output,
        maximum_items,
        maximum_bytes,
        columns,
        projections,
        calculations,
    } = step.local.as_ref()?
    else {
        return None;
    };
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
        result = decide(&fields)?;
        for field in result.values_mut() {
            field.publish = false;
        }
    } else {
        if !one_collection(&fields) {
            return None;
        }
        for (id, key) in projections {
            result.insert(id.clone(), fields.get(key)?.clone());
        }
        for (id, op) in calculations {
            result.insert(id.clone(), op.infer_selection(&fields)?);
        }
    }
    if crate::work::list_bound(&result, source.maximum_items?.get()) > u64::from(*maximum_bytes) {
        return None;
    }
    let basis = derived(
        source.basis == Basis::Proposed || fields.values().any(|f| f.basis == Basis::Proposed),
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
    Some(outputs)
}

pub(crate) fn check(
    plan: &Plan,
    p: &Process,
    step: &Step,
    state: &Fields,
    decision_inputs: &mut Fields,
) -> Checked<Fields> {
    let inputs = step
        .inputs
        .iter()
        .map(|(key, m)| {
            let what = if key == ITEMS_INPUT {
                "The list".to_owned()
            } else {
                format!("The input \"{key}\"")
            };
            let Some(source) = m.source() else {
                return Err(refused(
                    &step.id,
                    &format!("{what} takes no fixed value."),
                    "Take it from an earlier step.",
                ));
            };
            let field = available(state, source).ok_or_else(|| {
                refused(
                    &step.id,
                    &format!(
                        "{what} cannot be filled: {}.",
                        words::absent(p, state, source)
                    ),
                    "Choose a value that is known on every path to this step.",
                )
            })?;
            Ok((key.clone(), field.clone()))
        })
        .collect::<Checked<Fields>>()?;
    if let Some(Local::Script(name)) = &step.local {
        return plan.script_outputs(name, step, &inputs);
    }
    let Some(Local::Prepare(ops)) = &step.local else {
        // Keep the table's specific proof failure and witness, including when
        // only this per-item domain is invalid.
        let mut failure = None;
        let decide = |fields: &Fields| {
            let d = plan.decisions.get(&step.reference)?;
            if plan.composition.is_some() {
                let outputs = d
                    .prove_outputs(fields)
                    .map_err(|d| failure = Some(d))
                    .ok()?;
                decision_inputs.clone_from(fields);
                return Some(outputs);
            }
            if fields
                .values()
                .any(|f| !matches!(f.basis, Basis::Confirmed | Basis::Derived))
            {
                return None;
            }
            Some(Index::from([(d.output.clone(), d.prove(fields).ok()?)]))
        };
        return infer_each(p, step, &inputs, decide).ok_or_else(|| {
            failure.unwrap_or_else(|| {
                refused(
                    &step.id,
                    "This step cannot work through the rows of its list.",
                    "Take one list that is always there, use only fields of its rows and the other inputs, and set maxItems and maxBytes at least as high as the limits of the list.",
                )
            })
        });
    };
    if !one_collection(&inputs) {
        return Err(refused(
            &step.id,
            "This step takes more than one list.",
            "Take one list, and prepare the others in steps of their own.",
        ));
    }
    let mut outputs = Fields::new();
    for (key, op) in ops {
        let at = format!("{}.{key}", step.id);
        let field = match op {
            Transform::Project(src) => {
                let mut field = inputs
                    .get(src)
                    .ok_or_else(|| {
                        refused(
                            &step.id,
                            &format!("\"{key}\" copies the input \"{src}\", and this step has no such input."),
                            "Add the input, or copy another one.",
                        )
                    })?
                    .clone();
                field.on = Default::default();
                field
            }
            Transform::Flatten(f) => {
                let source = inputs
                    .get(&f.items)
                    .filter(|s| !s.optional)
                    .ok_or_else(|| {
                        refused(
                            &at,
                            &format!("\"{key}\" needs a list that is always there."),
                            "Name an input of this step that holds such a list.",
                        )
                    })?;
                nested::flatten_shape(
                    source,
                    &f.child,
                    &f.columns,
                    f.maximum_items,
                    f.maximum_bytes,
                    &at,
                )?
            }
            _ => op.infer_selection(&inputs).ok_or_else(|| {
                refused(
                    &at,
                    &format!("\"{key}\" cannot be worked out from the inputs of this step."),
                    "Take a list that is always there, and compare a field of its rows with a value of the same type.",
                )
            })?,
        };
        outputs.insert(key.clone(), field);
    }
    Ok(outputs)
}

/// Full ordered keys for private scope state only, keyed by qualified output.
/// A key does not become an owner input, an end result or a progress value.
pub(crate) type Paths = Index<Vec<nested::KeyPath>>;
type IndexRef<'a> = std::collections::BTreeMap<&'a str, &'a Value>;

/// Only an explicit flatten creates a collection addressed by private paths
/// instead of a declared scalar key. Follow operations that retain exactly
/// one path per output row. An unkeyed procedure input is never sufficient.
pub(crate) fn has_private_paths<'a>(process: &'a Process, mut source: &'a str) -> bool {
    for _ in 0..process.steps.len() {
        let Some((id, field)) = source.split_once('.') else {
            return false;
        };
        let Some(step) = process.source_step(id) else {
            return false;
        };
        let input = match &step.local {
            Some(Local::Prepare(ops)) => match ops.get(field) {
                Some(Transform::Flatten(_)) => return true,
                Some(Transform::Filter(name, ..) | Transform::Project(name)) => name.as_str(),
                _ => return false,
            },
            Some(Local::Each { output, .. }) if output == field => "",
            _ => match &step.control {
                Some(crate::Control::Items {
                    source: rows,
                    output,
                    ..
                }) if output == field => {
                    source = rows;
                    continue;
                }
                _ => return false,
            },
        };
        let Some(prior) = step.inputs.get(input).and_then(Mapping::source) else {
            return false;
        };
        source = prior;
    }
    false
}

pub(crate) fn source_field<'a>(
    plan: &'a Plan,
    process: &'a Process,
    path: &str,
) -> Option<&'a Field> {
    let (id, name) = path.split_once('.')?;
    let step = process.source_step(id)?;
    match step.kind {
        Kind::Event | Kind::Request | Kind::Callable => process.input.get(name),
        Kind::User | Kind::Service => plan.operation(step)?.outputs.get(name),
        Kind::Call if step.control.is_none() => plan
            .composition
            .as_ref()?
            .returns
            .get(&step.reference)?
            .get(name),
        _ => step.local_outputs.get(name),
    }
}

/// A checked operation reads at most one collection. Use its frozen paths if
/// an earlier operation hid the identity columns, otherwise project the
/// complete keyed observation once before doing any row selection.
fn input_paths(prior: &Paths, path: &str, field: &Field, value: &Value) -> Checked<Paths> {
    let mut keys = Paths::new();
    if let Some(roots) = prior.get(path) {
        if value
            .as_array()
            .is_none_or(|rows| rows.len() != roots.len())
        {
            return Err(bad(path));
        }
        let prefix = format!("{path}.");
        keys.insert(String::new(), roots.clone());
        for (k, v) in prior {
            if let Some(name) = k.strip_prefix(&prefix) {
                keys.insert(name.into(), v.clone());
            }
        }
    } else if field.is_nested() && field.identity.is_some() {
        let projection =
            nested::project(field, Some(value), field, path)?.ok_or_else(|| bad(path))?;
        keys = projection.descendants;
        keys.insert(String::new(), projection.paths);
    }
    Ok(keys)
}

/// Copy the same selection to the private paths, including descendants of
/// retained fields only. Never identify a row by the projected scalar values.
fn forward(
    paths: &Paths,
    from: &str,
    output: &mut Paths,
    to: &str,
    filter: Option<(&[String], &[usize])>,
) -> Checked<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let roots = paths.get(from).map_or(&[][..], Vec::as_slice);
    let selected = match filter {
        Some((_, indices)) => indices
            .iter()
            .map(|&i| roots.get(i).cloned().ok_or_else(|| bad(to)))
            .collect::<Checked<Vec<_>>>()?,
        None => roots.to_vec(),
    };
    let depth = roots.first().map_or(0, Vec::len);
    let prefix = if from.is_empty() {
        String::new()
    } else {
        format!("{from}.")
    };
    let kept: std::collections::BTreeSet<_> = selected.iter().map(Vec::as_slice).collect();
    for (name, descendants) in paths {
        let Some(tail) = name.strip_prefix(&prefix).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some((fields, _)) = filter {
            if !fields
                .iter()
                .any(|f| Some(f.as_str()) == tail.split('.').next())
            {
                continue;
            }
        }
        let copied = descendants
            .iter()
            .filter(|p| p.get(..depth).is_some_and(|root| kept.contains(root)))
            .cloned()
            .collect();
        output.insert(format!("{to}.{tail}"), copied);
    }
    output.insert(to.into(), selected);
    Ok(())
}

impl Transform {
    /// Record the matching source positions while evaluating the predicate.
    /// The offset advances by a whole parent group, including rejected rows.
    fn evaluate(
        &self,
        inputs: &IndexRef<'_>,
        at: &str,
        offset: usize,
        indices: &mut Vec<usize>,
    ) -> Checked<Value> {
        let error = || bad(at);
        let (list, pred) = self.selection().ok_or_else(error)?;
        let items = inputs
            .get(list)
            .and_then(|v| v.as_array())
            .ok_or_else(error)?;
        let mut count = 0;
        let mut selected = Vec::new();
        for (i, row) in items.iter().enumerate() {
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
            if let Transform::Filter(_, _, keys) = self {
                indices.push(offset + i);
                let subset = keys
                    .iter()
                    .filter_map(|k| Some((k.clone(), row.get(k)?.clone())))
                    .collect::<Index<_>>();
                selected.push(json!(subset));
            }
        }

        Ok(match self {
            Transform::Any(..) => json!(count > 0),
            Transform::Filter(..) => Value::Array(selected),
            _ => json!(count),
        })
    }
}

pub(crate) fn execute(
    plan: &Plan,
    process: &Process,
    step: &Step,
    observed: &Index<Value>,
    progress: &mut Progress,
) -> Checked<Index<Value>> {
    execute_with_paths(
        plan,
        process,
        step,
        observed,
        progress,
        &Paths::new(),
        (&step.id, None),
    )
    .map(|(values, _)| values)
}

pub(crate) fn execute_with_paths(
    plan: &Plan,
    process: &Process,
    step: &Step,
    observed: &Index<Value>,
    progress: &mut Progress,
    prior: &Paths,
    location: (&str, Option<&mut Vec<String>>),
) -> Checked<(Index<Value>, Paths)> {
    let (path, mut trace) = location;
    let error = || bad(&step.id);
    let inputs = step
        .inputs
        .iter()
        .filter_map(|(k, m)| Some((k.as_str(), observed.get(m.source()?)?)))
        .collect::<IndexRef<'_>>();

    let mut outputs = Index::new();
    let mut paths = Paths::new();
    let local = step.local.as_ref().ok_or_else(error)?;
    let mut keys = Paths::new();
    if let Some((&name, &value)) = inputs.iter().find(|(_, v)| v.is_array()) {
        let path = step.inputs[name].source().ok_or_else(error)?;
        let field = source_field(plan, process, path).ok_or_else(error)?;
        if !matches!(local, Local::Prepare(ops) if ops.values().all(|op| matches!(op,Transform::Flatten(_))))
        {
            keys = input_paths(prior, path, field, value)?;
        }
    }
    match local {
        Local::Script(_) => {
            let result = plan.script_result(step, observed, crate::script::Run::New)?;
            outputs = serde_json::from_value(result.output)
                .map_err(|_may_quote_script_output| error())?;
        }
        Local::Prepare(ops) => {
            for (key, op) in ops {
                let at = format!("{}.{key}", step.id);
                let value = match op {
                    Transform::Project(src) => {
                        let Some(value) = inputs.get(src.as_str()) else {
                            continue;
                        };
                        if value.is_array() {
                            forward(&keys, "", &mut paths, &at, None)?;
                        }
                        (*value).clone()
                    }
                    Transform::Flatten(f) => {
                        let path = step.inputs[&f.items].source().ok_or_else(error)?;
                        let field = source_field(plan, process, path).ok_or_else(error)?;
                        let value = inputs.get(f.items.as_str()).ok_or_else(error)?;
                        let mut flat = nested::flatten(
                            field,
                            value,
                            &f.child,
                            &f.columns,
                            f.maximum_items,
                            f.maximum_bytes,
                            &at,
                        )?;
                        let children = prior.get(&format!("{path}.{}", f.child));
                        if let Some(parents) = prior.get(path) {
                            // A callable can receive a list rooted in a caller's
                            // item. Restore the complete prefix by declared key
                            // before comparing the ordered descendants.
                            let id = field.identity.as_deref().ok_or_else(error)?;
                            let rows = value.as_array().ok_or_else(error)?;
                            if parents.len() != rows.len() {
                                return Err(error());
                            }
                            let mut prefixes = std::collections::BTreeMap::new();
                            for (row, keys) in rows.iter().zip(parents) {
                                let (_, key) = keys.last().ok_or_else(error)?;
                                if row[id] != *key || prefixes.insert(key, keys).is_some() {
                                    return Err(error());
                                }
                            }
                            for keys in &mut flat.paths {
                                let parent = prefixes.get(&keys[0].1).ok_or_else(error)?;
                                keys.splice(..1, parent.iter().cloned());
                            }
                        }
                        if children.is_some() || prior.contains_key(path) {
                            flat.verify_paths(
                                children.map_or(&[], Vec::as_slice),
                                &Index::new(),
                                &at,
                            )?;
                        }
                        paths.insert(at, flat.paths);
                        flat.value
                    }
                    _ => {
                        let mut selected = Vec::new();
                        let result = op.evaluate(&inputs, &at, 0, &mut selected)?;
                        if let Transform::Filter(_, _, keep) = op {
                            forward(&keys, "", &mut paths, &at, Some((keep, &selected)))?;
                        }
                        result
                    }
                };
                outputs.insert(key.clone(), value);
            }
        }
        Local::Each {
            item,
            output,
            columns,
            projections,
            calculations,
            ..
        } => {
            let at = format!("{}.{output}", step.id);
            let rows = inputs
                .get(ITEMS_INPUT)
                .and_then(|v| v.as_array())
                .ok_or_else(error)?;
            let mut selected: Index<Vec<usize>> = Index::new();
            let mut offset = 0;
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
                    let mut result = projections
                        .iter()
                        .filter_map(|(k, src)| Some((k.clone(), args.get(src)?.clone())))
                        .collect::<Index<_>>();
                    let inputs = args.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    for (id, op) in calculations {
                        let matches = selected.entry(id.clone()).or_default();
                        result.insert(id.clone(), op.evaluate(&inputs, &at, offset, matches)?);
                    }
                    offset += args.values().find_map(Value::as_array).map_or(0, Vec::len);
                    json!(result)
                } else {
                    let decision = &plan.decisions[&step.reference];
                    let site = format!("{path}[{i}]");
                    let result = decision
                        .apply(&args, &site, progress, trace.as_deref_mut())
                        .map_err(|d| {
                            if plan.composition.is_some() {
                                d
                            } else {
                                bad(&site)
                            }
                        })?;
                    json!(result)
                };
                values.push(value);
            }

            if let Some(roots) = keys.get("") {
                paths.insert(at.clone(), roots.clone());
                let child = |k: &str| {
                    columns[k]
                        .split_once('.')
                        .map(|(_, field)| field)
                        .ok_or_else(error)
                };
                for (id, k) in projections {
                    let field = child(k)?;
                    if keys.contains_key(field) {
                        forward(&keys, field, &mut paths, &format!("{at}.{id}"), None)?;
                    }
                }
                for (id, op) in calculations {
                    if let Transform::Filter(k, _, keep) = op {
                        let matches = selected.get(id).map_or(&[][..], Vec::as_slice);
                        forward(
                            &keys,
                            child(k)?,
                            &mut paths,
                            &format!("{at}.{id}"),
                            Some((keep, matches)),
                        )?;
                    }
                }
            }
            outputs.insert(output.clone(), Value::Array(values));
        }
    }
    validate(&step.local_outputs, &json!(&outputs), &step.id)?;
    Ok((outputs, paths))
}
