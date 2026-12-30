// SPDX-License-Identifier: Apache-2.0
//! Native DMN tables. Rule identity is trace data, never a business field.
use crate::{
    condition::{domain, typed},
    fields::{field_name, integer, local},
    problem,
    xml::*,
    Basis, Checked, Field, Fields, Index, Type,
};
use registry_flow_feel as feel;
use registry_platform_yaml::{LocalId, UniqueList};
use roxmltree::Node;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod proof;
mod reader;
#[cfg(test)]
mod tests;

pub(crate) use reader::{read, read_v2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
enum Policy {
    Unique,
    Any,
    First,
    RuleOrder,
    #[serde(rename = "collect-count")]
    Count,
    #[serde(rename = "collect-sum")]
    Sum,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Column {
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    #[serde(rename = "xmlId")]
    id: String,
    name: String,
    label: String,
    #[serde(rename = "type")]
    kind: Type,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    codes: Vec<LocalId>,
    /// The author lets an end return this result.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    publish: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct Table {
    #[serde(skip)]
    v2: bool,
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    #[serde(rename = "xmlId")]
    id: String,
    policy: Policy,
    inputs: Vec<Column>,
    outputs: Vec<Column>,
}

impl Table {
    // The existing one-code UNIQUE plan has an exact representation on disk.
    fn scalar(&self) -> bool {
        self.policy == Policy::Unique
            && self.outputs.len() == 1
            && self.outputs[0].kind == Type::Code
    }

    // Everything about such a table is in the decision that holds it.
    fn plain(&self) -> bool {
        self.scalar() && !self.outputs[0].publish
    }
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Decision {
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub file: String,
    pub label: String,
    pub inputs: Index<Type>,
    pub output: String,
    pub codes: Vec<String>,
    pub rules: Vec<Rule>,
    #[serde(skip_serializing_if = "Table::plain")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    table: Table,
    #[serde(skip)]
    projection: Fields,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Rule {
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub label: String,
    pub tests: Index<String>,
    pub result: String,
    #[serde(skip_serializing_if = "Index::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub outputs: Index<Value>,
    #[serde(skip)]
    cells: Index<Cell>,
}

/// One input entry. `exact` reads the same text as FEEL. It also answers for
/// texts, decimals and dates, which the older tests do not know.
#[derive(Debug, Clone)]
struct Cell {
    test: Test,
    exact: feel::Condition,
}

impl Cell {
    fn matches(
        &self,
        kind: Type,
        value: Option<&Value>,
        budget: &mut feel::Budget,
    ) -> Result<bool, feel::Error> {
        let whole = value.is_none_or(|v| number(v).is_some());
        match &self.test {
            Test::Exact => {}
            Test::Interval(..) if !whole => {}
            test => return Ok(test.matches(value)),
        }
        let mut world = BTreeMap::new();
        if let Some(value) = value {
            let wrong = || feel::Error {
                reason: feel::Reason::Value,
                value: None,
                at: None,
            };
            let typed = typed(column_type(kind), value).ok_or_else(wrong)?;
            world.insert(feel::INPUT.to_owned(), typed);
        }
        Ok(self.exact.answer(&world, budget)? == feel::Answer::Yes)
    }
}

/// The values that a column of this type compares.
fn column_type(kind: Type) -> feel::Type {
    match kind {
        Type::Integer | Type::Decimal => feel::Type::Number,
        Type::Boolean => feel::Type::YesNo,
        Type::Date => feel::Type::Date,
        _ => feel::Type::Text,
    }
}

#[derive(Debug, Clone)]
enum Test {
    /// Only FEEL reads this cell.
    Exact,
    Any,
    Missing,
    Interval(i64, i64),
    Bool(bool),
    Code(String),
}
impl Test {
    fn matches(&self, v: Option<&Value>) -> bool {
        match self {
            Self::Exact => false,
            Self::Any => true,
            Self::Missing => v.is_none(),
            Self::Interval(lo, hi) => v.and_then(number).is_some_and(|x| (*lo..=*hi).contains(&x)),
            Self::Bool(b) => v.and_then(Value::as_bool) == Some(*b),
            Self::Code(c) => v.and_then(Value::as_str) == Some(c.as_str()),
        }
    }
}

fn number(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| integer(v.as_str()?))
}

fn encoded(n: i64, field: &Field) -> Value {
    if field.minimum_text.is_some() {
        Value::String(n.to_string())
    } else {
        n.into()
    }
}

impl Decision {
    /// Whether a column can read a field of this type. A text column also
    /// reads codes, and a number column whole numbers and decimals.
    pub(crate) fn takes(&self, column: &str, source: Type) -> bool {
        let Some(&kind) = self.inputs.get(column) else {
            return false;
        };
        let text = |t| matches!(t, Type::Code | Type::String);
        let number = |t| matches!(t, Type::Integer | Type::Decimal);
        kind == source
            || self.table.v2 && (text(kind) && text(source) || number(kind) && number(source))
    }

    fn matches(&self, values: &Index<Value>) -> Checked<Vec<&Rule>> {
        // The reader has charged all cells of the table to one such budget.
        let mut budget = feel::Budget::default();
        let mut matching = Vec::new();
        for rule in &self.rules {
            let mut all = true;
            for (name, cell) in &rule.cells {
                all = all
                    && cell
                        .matches(self.inputs[name], values.get(name), &mut budget)
                        .map_err(|_a_value_of_a_wrong_type| self.wrong_input())?;
            }
            if all {
                matching.push(rule);
            }
        }
        Ok(matching)
    }

    fn wrong_input(&self) -> crate::Diagnostic {
        self.failure(
            "decision.input",
            "An input has no matching typed column.",
            "Omit absent fields and preserve the declared integer encoding.",
        )
    }

    fn failure(&self, code: &str, message: &str, fix: &str) -> crate::Diagnostic {
        let id = if self.table.v2 && local(&self.table.id) {
            &self.table.id
        } else {
            &self.id
        };
        problem(code, id, message, fix).at(&self.file)
    }

    fn require_scalar(&self) -> Checked<()> {
        if self.table.scalar() {
            return Ok(());
        }
        Err(self.failure(
            "decision.result",
            "This use expects one UNIQUE code output.",
            "Map the complete decision result or use a UNIQUE table with one code column.",
        ))
    }

    pub(crate) fn evaluate<'a>(&'a self, values: &'a Index<Value>) -> Checked<&'a Rule> {
        self.require_scalar()?;
        if let [row] = self.matches(values)?.as_slice() {
            return Ok(*row);
        }
        Err(problem(
            "decision.invalid",
            &self.id,
            "The checked table did not have one matching rule.",
            "Check the input projection and table version.",
        ))
    }

    // A table's declaration has no authority of its own. Only a proof at
    // an individual checked use can describe the basis of its outputs.
    pub(crate) fn declared_outputs(&self) -> Value {
        if self.table.scalar() {
            return json!({(self.output.clone()):self.codes});
        }
        json!(self
            .projection
            .iter()
            .map(|(key, f)| (key, f.kind))
            .collect::<std::collections::BTreeMap<_, _>>())
    }

    pub(crate) fn explanation(&self) -> Option<String> {
        if !self.table.v2 {
            return None;
        }
        let columns = self
            .table
            .outputs
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Some(match self.table.policy {
            Policy::Unique => format!("UNIQUE returns {columns} from the only matching row."),
            Policy::First => format!("FIRST returns {columns} from the first matching row in table order."),
            Policy::Any => format!("ANY returns {columns} once. All matching rows must agree on every output."),
            Policy::RuleOrder => format!("RULE ORDER returns an item with {columns} for each match in table order, including duplicates, and the total count."),
            Policy::Count => format!("COLLECT COUNT returns the number of matches in {columns}, or zero for no matches."),
            Policy::Sum => format!("COLLECT SUM adds {columns} from each match, or returns zero for no matches."),
        })
    }

    // A decision has a single atomic business projection. Record its rule
    // selection separately, under the exact call path (including any item).
    pub(crate) fn apply(
        &self,
        inputs: &Index<Value>,
        path: &str,
        progress: &mut crate::Progress,
        trace: Option<&mut Vec<String>>,
    ) -> Checked<Index<Value>> {
        if !self.table.v2 {
            let rule = self.evaluate(inputs)?;
            progress.rule.insert(path.to_owned(), rule.id.clone());
            return Ok(Index::from([(self.output.clone(), json!(rule.result))]));
        }
        let (values, ids) = self.evaluate_outputs(inputs)?;
        if let Some(trace) = trace {
            let selection = match ids.as_slice() {
                [] => "no rules".to_owned(),
                [id] => format!("rule {id}"),
                _ => format!("rules {}", ids.join(", ")),
            };
            trace.push(format!("{path} matched {selection} in {}.", self.id));
        }
        if self.table.scalar() {
            progress.rule.insert(path.to_owned(), ids[0].clone());
        } else {
            progress.matched_rules.insert(path.to_owned(), ids);
        }
        Ok(values)
    }

    // One policy check for both representative proof cells and real execution.
    // No input values enter a runtime diagnostic.
    fn check_matches(&self, rows: &[&Rule]) -> Checked<Option<i64>> {
        match self.table.policy {
            Policy::Count => return Ok(Some(rows.len() as i64)),
            Policy::Sum => {
                let key = &self.table.outputs[0].name;
                let mut sum = 0i64;
                for row in rows {
                    let term = row.outputs.get(key).and_then(number).ok_or_else(|| {
                        self.failure(
                            "decision.literal",
                            "A SUM term is missing or is not an integer.",
                            "Check the approved table and its integer output column.",
                        )
                    })?;
                    sum = sum.checked_add(term).ok_or_else(|| {
                        self.failure(
                            "decision.overflow",
                            "An ordered SUM exceeds the signed 64-bit integer range.",
                            "Reduce the integer literals or constrain which rows can match together.",
                        )
                    })?;
                }
                return Ok(Some(sum));
            }
            Policy::RuleOrder => return Ok(None),
            _ => {}
        }
        let Some(first) = rows.first() else {
            return Err(self.failure(
                "decision.gap",
                "No rule covers this input.",
                "Add a row for the uncovered case, including any optional absence.",
            ));
        };
        match self.table.policy {
            Policy::Unique if rows.len() != 1 => Err(self.failure(
                "decision.overlap",
                "Several rules cover this input.",
                "Adjust the indicated boundaries so exactly one rule matches.",
            )),
            Policy::Any if rows[1..].iter().any(|r| r.outputs != first.outputs) => Err(self
                .failure(
                    "decision.overlap",
                    "Matching ANY rows disagree on an output.",
                    "Make every output column equal in overlapping rows or separate their tests.",
                )),
            _ => Ok(None),
        }
    }

    /// Evaluate a projection already validated against its source fields.
    /// The caller checks optionality, bounds and whether a whole integer
    /// column uses canonical text. The same table can serve several domains.
    /// Only the projected map may flow to downstream mappings. The ordered
    /// IDs belong only to the private trace. FIRST records its winner.
    pub fn evaluate_outputs(&self, inputs: &Index<Value>) -> Checked<(Index<Value>, Vec<String>)> {
        if inputs.iter().any(|(key, v)| !match self.inputs.get(key) {
            Some(Type::Boolean) => v.is_boolean(),
            Some(Type::Code | Type::String) => v.is_string(),
            // A decimal is text, and so is an integer beyond the JSON range.
            Some(Type::Integer | Type::Decimal) => match v.as_str() {
                Some(text) => feel::Value::number(text).is_some(),
                None => number(v).is_some_and(|n| integer_field(n, n).minimum_text.is_none()),
            },
            Some(Type::Date) => typed(feel::Type::Date, v).is_some(),
            _ => false,
        }) {
            return Err(self.wrong_input());
        }
        let mut rows = self.matches(inputs)?;
        let aggregate = self.check_matches(&rows)?;
        if self.table.policy == Policy::First {
            rows.truncate(1);
        }
        let output = if let Some(result) = aggregate {
            let key = &self.table.outputs[0].name;
            Index::from([(key.clone(), encoded(result, &self.projection[key]))])
        } else if self.table.policy == Policy::RuleOrder {
            let items = Value::Array(rows.iter().map(|r| json!(r.outputs)).collect());
            if !self.projection["items"].accepts(&items) {
                return Err(self.failure(
                    "decision.limit",
                    "The result exceeds the checked item or byte limit.",
                    "Reduce the number of matching rows or the output columns.",
                ));
            }
            Index::from([("items".into(), items), ("count".into(), json!(rows.len()))])
        } else if self.table.scalar() {
            Index::from([(self.output.clone(), json!(rows[0].result))])
        } else {
            rows[0].outputs.clone()
        };
        Ok((output, rows.iter().map(|r| r.id.clone()).collect()))
    }
}

// Use the same interoperability boundary and encoding as every Flow integer.
fn integer_field(lo: i64, hi: i64) -> Field {
    let mut field = Field {
        kind: Type::Integer,
        minimum: Some(lo),
        maximum: Some(hi),
        basis: Basis::Derived,
        ..Default::default()
    };
    if field.bounds().is_none() {
        field.minimum = None;
        field.maximum = None;
        field.minimum_text = Some(lo.to_string());
        field.maximum_text = Some(hi.to_string());
    }
    field
}
