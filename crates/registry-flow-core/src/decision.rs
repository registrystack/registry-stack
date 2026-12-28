// SPDX-License-Identifier: Apache-2.0
//! UNIQUE proof by finite partition. For each integer interval only the first
//! member and the successor of its last member can change a row's truth value.
use crate::{
    fields::{field_name, integer, local},
    problem,
    xml::*,
    Checked, Field, Fields, Index, Type,
};
use registry_platform_yaml::{LocalId, UniqueList};
use roxmltree::Node;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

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
}
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Rule {
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub label: String,
    pub tests: Index<String>,
    pub result: String,
    #[serde(skip)]
    predicates: Index<Test>,
}
#[derive(Debug, Clone)]
enum Test {
    Any,
    Missing,
    Interval(i64, i64),
    Bool(bool),
    Code(String),
}
impl Test {
    fn matches(&self, v: Option<&Value>) -> bool {
        match self {
            Self::Any => true,
            Self::Missing => v.is_none(),
            Self::Interval(lo, hi) => v
                .and_then(|v| v.as_i64().or_else(|| integer(v.as_str()?)))
                .is_some_and(|x| (*lo..=*hi).contains(&x)),
            Self::Bool(b) => v.and_then(Value::as_bool) == Some(*b),
            Self::Code(c) => v.and_then(Value::as_str) == Some(c.as_str()),
        }
    }
}

fn quoted(s: &str) -> Option<String> {
    s.trim()
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|c| local(c))
        .map(str::to_owned)
}

fn unary(s: &str, ty: Type) -> Option<Test> {
    let s = s.trim();
    match s {
        "-" => return Some(Test::Any),
        "null" => return Some(Test::Missing),
        _ => {}
    }
    let equality = s.starts_with('=');
    let s = s.strip_prefix('=').unwrap_or(s).trim();
    if equality && ty == Type::Integer {
        let n = integer(s)?;
        return Some(Test::Interval(n, n));
    }
    match ty {
        Type::Code => Some(Test::Code(quoted(s)?)),
        Type::Boolean => Some(Test::Bool(s.parse().ok()?)),
        Type::Integer => {
            let (lo, hi) = if let Some(v) = s.strip_prefix("<=") {
                (i64::MIN, integer(v.trim())?)
            } else if let Some(v) = s.strip_prefix(">=") {
                (integer(v.trim())?, i64::MAX)
            } else if let Some(v) = s.strip_prefix('<') {
                (i64::MIN, integer(v.trim())?.checked_sub(1)?)
            } else if let Some(v) = s.strip_prefix('>') {
                (integer(v.trim())?.checked_add(1)?, i64::MAX)
            } else if s.starts_with(['[', '(']) && s.ends_with([']', ')']) {
                let (a, b) = s[1..s.len() - 1].split_once("..")?;
                (
                    integer(a.trim())?.checked_add(i64::from(s.starts_with('(')))?,
                    integer(b.trim())?.checked_sub(i64::from(s.ends_with(')')))?,
                )
            } else {
                let n = integer(s)?;
                (n, n)
            };
            (lo <= hi).then_some(Test::Interval(lo, hi))
        }
        _ => None,
    }
}

fn entry<'a, 'b>(n: Node<'a, 'b>, attrs: &[&str]) -> Checked<&'a str> {
    shape(n, attrs, &["text"])?;
    let t = one(n, "text")?;
    shape(t, &[], &["#text"])?;
    content(t)
}

pub(crate) fn read(file: &str, text: &str) -> Checked<Decision> {
    read_table(file, text, false)
}

pub(crate) fn read_v2(file: &str, text: &str) -> Checked<Decision> {
    read_table(file, text, true)
}

fn read_table(file: &str, text: &str, default_unique: bool) -> Checked<Decision> {
    let doc = parse(text)?;
    let root = doc.root_element();
    if !root.has_tag_name((DMN, "definitions")) {
        return Err(reject(root));
    }
    shape(
        root,
        &["id", "name", "namespace", "exporter", "exporterVersion"],
        &["decision"],
    )?;
    attr(root, "namespace")?;
    let node = one(root, "decision")?;
    shape(node, &["id", "name"], &["decisionTable"])?;
    let table = one(node, "decisionTable")?;
    shape(table, &["id", "hitPolicy"], &["input", "output", "rule"])?;
    // DMN 1.3 defaults to UNIQUE. Modelers omit the attribute when saving
    // this policy. An empty attribute still names an unsupported policy.
    match table.attribute("hitPolicy") {
        Some("UNIQUE") => {}
        None if default_unique => {}
        _ => return Err(reject(table)),
    }
    let mut columns = Vec::new();
    let mut inputs = Index::new();
    let mut rules = Vec::new();
    for col in children(table).filter(|n| n.tag_name().name() == "input") {
        shape(col, &["id", "label"], &["inputExpression"])?;
        let expr = one(col, "inputExpression")?;
        let key = entry(expr, &["id", "typeRef"])?;
        let kind = match attr(expr, "typeRef")? {
            "number" | "integer" => Type::Integer,
            "boolean" => Type::Boolean,
            "string" => Type::Code,
            _ => return Err(reject(expr)),
        };
        if !field_name(key) || inputs.insert(key.into(), kind).is_some() {
            return Err(reject(col));
        }
        columns.push((key, kind));
    }
    let out = one(table, "output")?;
    shape(out, &["id", "name", "typeRef", "label"], &["outputValues"])?;
    let output = attr(out, "name")?;
    if !field_name(output) || attr(out, "typeRef")? != "string" || !(1..=8).contains(&columns.len())
    {
        return Err(reject(out));
    }
    let codes = entry(one(out, "outputValues")?, &["id"])?
        .split(',')
        .map(quoted)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| reject(out))?;
    if codes.len() > 128 || codes.iter().collect::<BTreeSet<_>>().len() != codes.len() {
        return Err(reject(out));
    }
    for row in children(table).filter(|n| n.tag_name().name() == "rule") {
        shape(
            row,
            &["id", "label"],
            &["description", "inputEntry", "outputEntry"],
        )?;
        let label = if children(row).any(|n| n.has_tag_name((DMN, "description"))) {
            let description = one(row, "description")?;
            shape(description, &[], &["#text"])?;
            if row.has_attribute("label") {
                return Err(reject(description));
            }
            content(description)?
        } else {
            row.attribute("label").unwrap_or_default()
        };
        if !label.is_empty()
            && (label.len() > 512 || registry_platform_yaml::DisplayText::new(label).is_err())
        {
            return Err(reject(row));
        }
        let cells: Vec<_> = children(row)
            .filter(|n| n.tag_name().name() == "inputEntry")
            .collect();
        if cells.len() != columns.len() {
            return Err(reject(row));
        }
        let mut tests = Index::new();
        let mut predicates = Index::new();
        for ((key, ty), cell) in columns.iter().zip(cells) {
            let test = entry(cell, &["id"])?;
            tests.insert((*key).into(), test.into());
            predicates.insert((*key).into(), unary(test, *ty).ok_or_else(|| reject(cell))?);
        }
        let result = quoted(entry(one(row, "outputEntry")?, &["id"])?)
            .filter(|c| codes.contains(c))
            .ok_or_else(|| reject(row))?;
        rules.push(Rule {
            id: id(row)?,
            label: label.into(),
            tests,
            predicates,
            result,
        });
    }
    if rules.is_empty() || rules.len() > 256 {
        return Err(reject(table));
    }
    Ok(Decision {
        id: id(node)?,
        file: file.into(),
        label: node.attribute("name").unwrap_or_default().into(),
        inputs,
        output: output.into(),
        codes,
        rules,
    })
}

impl Decision {
    fn matches<'a>(&'a self, values: &'a Index<Value>) -> impl Iterator<Item = &'a Rule> {
        self.rules.iter().filter(move |rule| {
            rule.predicates
                .iter()
                .all(|(k, t)| t.matches(values.get(k)))
        })
    }
    pub(crate) fn evaluate<'a>(&'a self, values: &'a Index<Value>) -> Checked<&'a Rule> {
        let mut matching = self.matches(values);
        let first = matching.next();
        if let Some(row) = first {
            if matching.next().is_none() {
                return Ok(row);
            }
        }
        Err(problem(
            "decision.invalid",
            &self.id,
            "The checked table did not have one matching rule.",
            "Check the input projection and table version.",
        ))
    }

    fn partition(&self, key: &str, f: &Field) -> Checked<Vec<Option<Value>>> {
        let error = || {
            problem(
                "decision.domain",
                &self.id,
                "A column is incompatible with its input domain.",
                "Choose a bounded integer, boolean or declared code field.",
            )
        };
        let mut values = Vec::new();
        if f.optional {
            values.push(None)
        }
        match f.kind {
            Type::Boolean => values.extend([Some(json!(false)), Some(json!(true))]),
            Type::Code => {
                for row in &self.rules {
                    if let Test::Code(c) = &row.predicates[key] {
                        if !f.codes.iter().any(|v| v.as_str() == c) {
                            return Err(error());
                        }
                    }
                }
                values.extend(f.codes.iter().map(|v| Some(json!(v))));
            }
            Type::Integer => {
                let (a, b) = f.bounds().ok_or_else(error)?;
                let mut splits = BTreeSet::from([a]);
                for rule in &self.rules {
                    if let Test::Interval(lo, hi) = rule.predicates[key] {
                        if lo > a && lo <= b {
                            splits.insert(lo);
                        }
                        if hi >= a && hi < b {
                            splits.insert(hi + 1);
                        }
                    }
                }
                values.extend(splits.into_iter().map(|x| {
                    Some(if f.minimum_text.is_some() {
                        json!(x.to_string())
                    } else {
                        json!(x)
                    })
                }));
            }
            _ => return Err(error()),
        }
        Ok(values)
    }

    pub(crate) fn prove(&self, fields: &Fields) -> Checked<Field> {
        let mut combinations = 1usize;
        let mut partitions = Vec::new();
        for (k, f) in fields {
            let domain = self.partition(k, f)?;
            combinations = combinations.saturating_mul(domain.len());
            if combinations > 16384 || combinations * self.rules.len() * fields.len() > 1_000_000 {
                return Err(problem(
                    "decision.limit",
                    &self.id,
                    "The proof exceeds 16,384 cells or one million comparisons.",
                    "Reduce the number of rules, columns or interval boundaries.",
                ));
            }
            partitions.push((k, domain));
        }
        for i in 0..combinations {
            let mut index = i;
            let mut values = Index::new();
            for (key, domain) in &partitions {
                if let Some(value) = &domain[index % domain.len()] {
                    values.insert((*key).clone(), value.clone());
                }
                index /= domain.len();
            }
            let matching: Vec<_> = self.matches(&values).map(|row| &row.id).collect();
            if matching.len() != 1 {
                let (code, msg) = if matching.is_empty() {
                    ("decision.gap", "No rule covers this input.")
                } else {
                    ("decision.overlap", "Several rules cover this input.")
                };
                let mut d = problem(
                    code,
                    &self.id,
                    msg,
                    "Adjust the indicated boundaries so exactly one rule matches.",
                )
                .at(&self.file);
                d.counterexample = Some(Box::new(json!({"inputs":values,"rules":matching})));
                return Err(d);
            }
        }
        let codes = self
            .codes
            .iter()
            .map(LocalId::new)
            .collect::<Result<Vec<_>, _>>()
            .expect("checked codes");
        Ok(Field {
            kind: Type::Code,
            codes: UniqueList::new(codes).expect("unique codes"),
            publish: true,
            basis: crate::Basis::Derived,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests;
