// SPDX-License-Identifier: Apache-2.0

//! Resolve selectors against borrowed rows. Never materialise a joined
//! document. The generated program sees only its own scalar slots and lists.

use std::collections::{BTreeMap, HashSet};

use registry_platform_yaml::Diagnostic;
use rhai::Dynamic;
use serde_json::Value;

use super::{invalid, ByteLimit};
use crate::joins::{Relations, Row};
use crate::mapping::projection::target_node;
use crate::{
    canonical_target_path, parse_selector, parse_target_path, AdapterMapping, Assignment, Budget,
    CodeMap, MappingConstant, PathSegment, Refusal, WhenMissing,
};

pub(super) struct Projection(Vec<Field>);
struct Field {
    slot: String,
    path: String,
    input: Input,
}
enum Input {
    Constant(usize),
    Scalar {
        aliases: Vec<String>,
        steps: Vec<PathSegment>,
        table: Option<String>,
        omit: bool,
    },
    List(Box<List>),
}

struct List {
    from: String,
    path: Vec<String>,
    min: u64,
    max: u64,
    unique: Option<Vec<String>>,
    equal: Option<(Vec<String>, Vec<String>)>,
    children: Projection,
}

fn key_path(path: &str) -> Result<Vec<String>, Vec<Diagnostic>> {
    parse_target_path(path).map_err(|_| invalid("/assignments", "invalid property path"))
}

impl Projection {
    pub(super) fn compile(model: &AdapterMapping, schema: &Value) -> Result<Self, Vec<Diagnostic>> {
        Self::fields(model, &model.assignments, schema, "", "")
    }
    fn fields(
        model: &AdapterMapping,
        assignments: &[Assignment],
        schema: &Value,
        prefix: &str,
        pointer: &str,
    ) -> Result<Self, Vec<Diagnostic>> {
        let mut fields = Vec::with_capacity(assignments.len());
        for (i, a) in assignments.iter().enumerate() {
            let at = format!("{pointer}/assignments/{i}");
            let path = format!(
                "{prefix}{}",
                canonical_target_path(&a.target).expect("checked target")
            );
            let target = target_node(schema, &key_path(&a.target)?)
                .ok_or_else(|| invalid(&at, "invalid target path"))?;
            let input = if let Some(each) = &a.each {
                let equal = if let Some(rule) = &each.require_equal {
                    Some((key_path(&rule.item)?, key_path(&rule.root)?))
                } else {
                    None
                };
                Input::List(Box::new(List {
                    from: each.from.clone(),
                    path: key_path(&each.from)?,
                    min: target["minItems"].as_u64().unwrap_or_default(),
                    max: target["maxItems"].as_u64().expect("bounded array"),
                    unique: each.unique_by.as_deref().map(key_path).transpose()?,
                    equal,
                    children: Self::fields(
                        model,
                        &each.assignments,
                        &target["items"],
                        &format!("{path}[]."),
                        &format!("{at}/each"),
                    )?,
                }))
            } else if let Some(c) = &a.constant {
                Input::Constant(match c {
                    MappingConstant::Text(s) => s.len(),
                    _ => 1,
                })
            } else {
                let mut steps = parse_selector(a.from.as_deref().expect("checked selector"))
                    .map_err(|_| invalid(&at, "invalid source selector"))?;
                let mut aliases = vec![];
                while steps
                    .first()
                    .is_some_and(|s| model.joins.iter().any(|j| j.alias == s.name))
                {
                    aliases.push(steps.remove(0).name);
                }
                let table = a.code_map.as_ref().map(|id| id.as_str().to_owned());
                Input::Scalar {
                    steps,
                    aliases,
                    table,
                    omit: a.when_missing == WhenMissing::Omit,
                }
            };
            fields.push(Field {
                slot: i.to_string(),
                path,
                input,
            });
        }
        Ok(Self(fields))
    }

    pub(super) fn select<'a>(
        &self,
        source: &'a Value,
        relations: Option<&Relations<'a>>,
        tables: &BTreeMap<String, CodeMap>,
        budget: &mut Budget,
    ) -> Result<Dynamic, Refusal> {
        let mut evaluation = Evaluation {
            root: source,
            relations,
            tables,
            space: ByteLimit(budget.bytes),
            budget,
        };
        let root = Item::plain(source);
        evaluation.verify(self, root)?;
        evaluation.project(self, root)
    }
}

#[derive(Clone, Copy)]
struct Item<'a> {
    value: &'a Value,
    row: Option<Row<'a>>,
}
impl<'a> Item<'a> {
    fn plain(value: &'a Value) -> Self {
        Self { value, row: None }
    }
    fn joined(row: Row<'a>) -> Self {
        Self {
            value: row.value,
            row: Some(row),
        }
    }
}

struct Evaluation<'a, 'b> {
    root: &'a Value,
    relations: Option<&'b Relations<'a>>,
    tables: &'b BTreeMap<String, CodeMap>,
    space: ByteLimit,
    budget: &'b mut Budget,
}

fn at_path<'a>(mut value: &'a Value, steps: &[String]) -> Option<&'a Value> {
    for key in steps {
        value = value.get(key)?;
    }
    Some(value)
}
fn key<'a>(value: &'a Value, steps: &[String]) -> Option<&'a str> {
    at_path(value, steps)?.as_str().filter(|s| !s.is_empty())
}

impl<'a> Evaluation<'a, '_> {
    fn rows(
        &mut self,
        item: Item<'a>,
        list: &List,
        target: &str,
        filtered: bool,
    ) -> Result<Vec<Item<'a>>, Refusal> {
        if let Some(relations) = self.relations {
            let rows = if let Some(parent) = item.row {
                relations.matches(parent, &list.from, filtered)
            } else {
                relations.roots(filtered)
            };
            self.budget.charge(rows.len() as u64)?;
            return Ok(rows.into_iter().map(Item::joined).collect());
        }
        self.budget.charge(list.path.len() as u64)?;
        let rows = at_path(item.value, &list.path)
            .and_then(Value::as_array)
            .ok_or_else(|| Refusal::new("mapping.missing", target))?;
        if rows.len() > 100 {
            return Err(Refusal::exhausted());
        }
        self.budget.charge(rows.len() as u64)?;
        Ok(rows.iter().map(Item::plain).collect())
    }

    /// Uniqueness and parent equality refer to the original group. An
    /// inner join may remove the last, duplicate child from the result.
    fn verify(&mut self, projection: &Projection, item: Item<'a>) -> Result<(), Refusal> {
        for field in &projection.0 {
            let Input::List(list) = &field.input else {
                continue;
            };
            let mut seen = HashSet::new();
            for child in self.rows(item, list, &field.path, false)? {
                if !child.value.is_object() {
                    return Err(Refusal::new("mapping.conversion", &field.path));
                }
                if let Some(steps) = &list.unique {
                    self.budget.charge(steps.len() as u64)?;
                    let id = key(child.value, steps)
                        .ok_or_else(|| Refusal::new("mapping.invalid-key", &field.path))?;
                    if !seen.insert(id) {
                        return Err(Refusal::new("mapping.duplicate", &field.path));
                    }
                }
                if let Some((local, parent)) = &list.equal {
                    self.budget.charge((local.len() + parent.len()) as u64)?;
                    if key(child.value, local).is_none_or(|k| Some(k) != key(self.root, parent)) {
                        return Err(Refusal::new("mapping.relationship", &field.path));
                    }
                }
                self.verify(&list.children, child)?;
            }
        }
        Ok(())
    }

    fn project(&mut self, projection: &Projection, item: Item<'a>) -> Result<Dynamic, Refusal> {
        self.budget.charge(1)?;
        let mut selected = rhai::Map::new();
        for field in &projection.0 {
            self.budget.charge(1)?;
            let path = &field.path;
            let value = match &field.input {
                Input::Constant(bytes) => {
                    self.space.0 = self
                        .space
                        .0
                        .checked_sub(*bytes)
                        .ok_or_else(Refusal::exhausted)?;
                    continue;
                }
                Input::List(list) => {
                    let rows = self.rows(item, list, path, true)?;
                    if !(list.min..=list.max).contains(&(rows.len() as u64)) {
                        return Err(Refusal::new("mapping.relationship", path));
                    }
                    let mut children = Vec::with_capacity(rows.len());
                    for row in rows {
                        children.push(self.project(&list.children, row)?);
                    }
                    Dynamic::from_array(children)
                }
                Input::Scalar {
                    aliases,
                    steps,
                    table,
                    omit,
                } => {
                    let value = self.read(item, aliases, steps, path)?;
                    let Some(value) = scalar(
                        value,
                        path,
                        *omit,
                        table.as_ref().map(|id| &self.tables[id]),
                        self.budget,
                    )?
                    else {
                        continue;
                    };
                    // Charge the selected data before cloning it into the
                    // engine, including every repeated reference to a large value.
                    serde_json::to_writer(&mut self.space, value)
                        .map_err(|_| Refusal::exhausted())?;
                    rhai::serde::to_dynamic(value)
                        .map_err(|_| Refusal::new("mapping.conversion", path))?
                }
            };
            selected.insert(field.slot.clone().into(), value);
        }
        Ok(Dynamic::from_map(selected))
    }

    fn read(
        &mut self,
        mut item: Item<'a>,
        aliases: &[String],
        steps: &[PathSegment],
        path: &str,
    ) -> Result<Option<&'a Value>, Refusal> {
        let malformed = || Refusal::new("mapping.conversion", path);
        for alias in aliases {
            self.budget.charge(1)?;
            let row = item.row.ok_or_else(malformed)?;
            let Some(matched) = self
                .relations
                .ok_or_else(malformed)?
                .matches(row, alias, true)
                .first()
                .copied()
            else {
                return Ok(None);
            };
            item = Item::joined(matched);
        }
        walk(item.value, steps, path, self.budget)
    }
}

pub(super) fn scalar<'a>(
    value: Option<&'a Value>,
    path: &str,
    omit: bool,
    table: Option<&'a CodeMap>,
    budget: &mut Budget,
) -> Result<Option<&'a Value>, Refusal> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        if omit {
            return Ok(None);
        }
        return Err(Refusal::new("mapping.missing", path));
    };
    let value = if let Some(table) = table {
        budget.charge(1)?;
        value
            .as_str()
            .and_then(|key| table.lookup(key))
            .ok_or_else(|| Refusal::new("mapping.unmapped", path))?
    } else {
        value
    };
    if value.is_array() || value.is_object() || (value.is_u64() && !value.is_i64()) {
        return Err(Refusal::new("mapping.conversion", path));
    }
    Ok(Some(value))
}

/// Scalar scripts retain their original source argument and generated bytes.
/// Check their selectors with the same walk used for prepared projections.
pub(super) fn walk<'a>(
    mut value: &'a Value,
    steps: &[PathSegment],
    path: &str,
    budget: &mut Budget,
) -> Result<Option<&'a Value>, Refusal> {
    let malformed = || Refusal::new("mapping.conversion", path);
    for segment in steps {
        budget.charge(1)?;
        let Some(found) = value.as_object().ok_or_else(malformed)?.get(&segment.name) else {
            return Ok(None);
        };
        if found.is_null() {
            return Ok(None);
        }
        value = found;
        if let Some(filter) = &segment.filter {
            let rows = value.as_array().ok_or_else(malformed)?;
            if rows.len() > 100 {
                return Err(Refusal::exhausted());
            }
            let mut matched = None;
            for row in rows {
                budget.charge(1)?;
                let tag = row
                    .get(&filter.key)
                    .and_then(Value::as_str)
                    .ok_or_else(malformed)?;
                if tag == filter.value && matched.replace(row).is_some() {
                    return Err(Refusal::new("mapping.duplicate", path));
                }
            }
            let Some(row) = matched else {
                return Ok(None);
            };
            value = row;
        }
    }
    Ok(Some(value))
}
