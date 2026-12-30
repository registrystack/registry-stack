// SPDX-License-Identifier: Apache-2.0
//! The conditions of an exclusive gateway. A comparison with one code keeps
//! its own form, and with it the digest of an earlier package. Every other
//! condition keeps its text.
use crate::{
    check::available, fields::local, problem, xml::field_path, Checked, Diagnostic, Field, Fields,
    Finding, Index, Plan, Process, Step, Type,
};
use registry_flow_feel as feel;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "Condition")
)]
pub(crate) struct CodeCase {
    field: String,
    code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub(crate) enum ConditionForm {
    Code(CodeCase),
    Expression { expression: String },
}

#[derive(Debug, Clone)]
pub struct Condition {
    form: ConditionForm,
    parsed: feel::Condition,
    /// The checked type of every value it reads.
    types: Index<feel::Type>,
    /// Earlier paths of the gateway that can be true together with this one,
    /// each with an example.
    pub(crate) earlier: Index<feel::Example>,
}

/// Two conditions are equal if a file writes them alike. What a check adds
/// follows from that and from the process.
impl PartialEq for Condition {
    fn eq(&self, other: &Self) -> bool {
        self.form == other.form
    }
}
impl Eq for Condition {}

impl Serialize for Condition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.form.serialize(serializer)
    }
}

/// As an owner summary says it.
impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.form {
            ConditionForm::Code(case) => write!(f, "{} is {}", case.field, case.code),
            ConditionForm::Expression { expression } => f.write_str(expression),
        }
    }
}

impl Condition {
    /// The form `step.field = "code"`, and nothing else.
    pub(crate) fn code_only(text: &str) -> Option<Self> {
        let (field, code) = text.split_once('=')?;
        let field = field.trim();
        let code = code
            .trim()
            .strip_prefix('"')?
            .strip_suffix('"')
            .filter(|s| local(s))?;
        field_path(field).then(|| Self::code(field, code))
    }

    /// Any condition in the supported part of FEEL.
    pub(crate) fn read(text: &str) -> Result<Self, feel::Error> {
        if let Some(code) = Self::code_only(text) {
            return Ok(code);
        }
        let parsed = feel::Condition::parse(text)?;
        Ok(match parsed.equals_text() {
            Some((field, code)) if local(code) => Self::code(field, code),
            _ => Self {
                form: ConditionForm::Expression {
                    expression: text.to_owned(),
                },
                parsed,
                types: Index::new(),
                earlier: Index::new(),
            },
        })
    }

    fn code(field: &str, code: &str) -> Self {
        Self {
            parsed: feel::Condition::equals(field, code),
            form: ConditionForm::Code(CodeCase {
                field: field.to_owned(),
                code: code.to_owned(),
            }),
            types: Index::new(),
            earlier: Index::new(),
        }
    }

    /// Every value it reads, as `step.field`.
    pub fn fields(&self) -> BTreeSet<&str> {
        self.parsed.values()
    }

    /// The field and the code, if it is only `step.field = "code"`.
    pub fn code_case(&self) -> Option<(&str, &str)> {
        match &self.form {
            ConditionForm::Code(case) => Some((&case.field, &case.code)),
            ConditionForm::Expression { .. } => None,
        }
    }

    /// The text of a condition expression that reads as this condition.
    pub(crate) fn text(&self) -> String {
        match &self.form {
            ConditionForm::Code(case) => format!("{} = \"{}\"", case.field, case.code),
            ConditionForm::Expression { expression } => expression.clone(),
        }
    }

    /// Check names and types where these fields are available, and keep the
    /// types for the run. `at` is the element that carries the condition.
    pub(crate) fn check(&mut self, step: &str, at: &str, state: &Fields) -> Checked<()> {
        let mut types = Index::new();
        for name in self.parsed.values() {
            let Some(field) = available(state, name) else {
                continue;
            };
            let Some(domain) = domain(field) else {
                return Err(problem(
                    "condition.invalid",
                    at,
                    &format!("At {step}: {name} is a reference or a list, which a condition cannot compare."),
                    "Compare a text, a number, a date, a yes or no, or a choice.",
                ));
            };
            types.insert(name.to_owned(), domain.kind.value_type());
        }
        self.parsed
            .check(
                |name| types.get(name).copied(),
                |name, code| {
                    state
                        .get(name)
                        .is_some_and(|f| f.codes.iter().any(|c| c.as_str() == code))
                },
            )
            .map_err(|error| refused(step, at, &error))?;
        self.types = types;
        Ok(())
    }

    /// `Missing` if the answer depends on a value that is not there. An error
    /// means that a value does not have its checked type.
    pub fn answer(&self, values: &Index<Value>) -> Result<feel::Answer, feel::Error> {
        let mut world = BTreeMap::new();
        self.observe(values, &mut world)?;
        self.parsed.answer(&world, &mut feel::Budget::default())
    }

    fn observe(
        &self,
        values: &Index<Value>,
        world: &mut BTreeMap<String, feel::Value>,
    ) -> Result<(), feel::Error> {
        for name in self.parsed.values() {
            let wrong = |reason| feel::Error {
                reason,
                value: Some(name.to_owned()),
                at: None,
            };
            let kind = self
                .types
                .get(name)
                .ok_or_else(|| wrong(feel::Reason::UnknownValue))?;
            let Some(value) = values.get(name).filter(|v| !v.is_null()) else {
                continue;
            };
            let text = value.as_str();
            let typed = match kind {
                feel::Type::Text | feel::Type::Choice => text.map(feel::Value::text),
                // Decimals and integers beyond the exact JSON range are text.
                feel::Type::Number => match text {
                    Some(text) => feel::Value::number(text),
                    None => value
                        .as_i64()
                        .and_then(|n| feel::Value::number(&n.to_string())),
                },
                feel::Type::YesNo => value.as_bool().map(feel::Value::YesNo),
                feel::Type::Date => text.and_then(feel::Value::date),
                feel::Type::DateTime => text.and_then(feel::Value::date_time),
            };
            let typed = typed.ok_or_else(|| wrong(feel::Reason::Value))?;
            world.insert(name.to_owned(), typed);
        }
        Ok(())
    }
}

pub(crate) fn refused(step: &str, at: &str, error: &feel::Error) -> Diagnostic {
    problem(
        "condition.invalid",
        at,
        &format!("At {step}: {}", error.message()),
        error.fix(),
    )
}

fn domain(field: &Field) -> Option<feel::Domain> {
    let kind = match field.kind {
        Type::String => feel::Kind::Text {
            minimum_chars: field.minimum_chars(),
        },
        Type::Code => feel::Kind::Choice(field.codes.iter().map(ToString::to_string).collect()),
        Type::Integer => {
            let domain = field.integer_domain()?;
            feel::Kind::Number {
                first: domain.first.into(),
                last: domain.last.into(),
                step: domain.step.into(),
                scale: 0,
            }
        }
        Type::Decimal => feel::Kind::decimal(field.scale?.get()),
        Type::Boolean => feel::Kind::YesNo,
        Type::Date => feel::Kind::Date,
        Type::Instant => feel::Kind::DateTime,
        Type::Reference | Type::Collection => return None,
    };
    Some(feel::Domain {
        kind,
        optional: field.optional,
    })
}

/// An example of a check. Its values are made up from the conditions.
fn described(example: &feel::Example) -> String {
    let one = |(name, value): (&String, &Option<feel::Value>)| match value {
        Some(value) => format!("{name} is {value}"),
        None => format!("{name} is missing"),
    };
    example.iter().map(one).collect::<Vec<_>>().join(", ")
}

fn counterexample(example: &feel::Example) -> Box<Value> {
    let inputs: Index<_> = example
        .iter()
        .map(|(name, value)| (name.clone(), value.as_ref().map(ToString::to_string)))
        .collect();
    Box::new(json!({ "inputs": inputs }))
}

#[derive(Default)]
pub(crate) struct Reviewed {
    /// What is known behind each path.
    exits: Index<feel::Exit>,
    /// For each path the earlier ones that can be true with it.
    pub earlier: Index<Index<feel::Example>>,
}

impl Reviewed {
    /// Keep what taking this path proves about the values it asked for.
    pub fn narrow(&self, path: &str, state: &mut Fields) {
        let Some(exit) = self.exits.get(path) else {
            return;
        };
        for name in &exit.present {
            if let Some(field) = state.get_mut(name) {
                field.optional = false;
            }
        }
        for (name, codes) in &exit.codes {
            if let Some(field) = state.get_mut(name) {
                let known = field
                    .codes
                    .iter()
                    .filter(|code| codes.contains(code.as_str()))
                    .cloned()
                    .collect();
                field.codes = registry_platform_yaml::UniqueList::new(known)
                    .expect("a part of a unique list is unique");
            }
        }
    }
}

/// Prove that every value takes one path and that every path can be taken.
pub(crate) fn review(p: &Process, step: &Step, state: &Fields) -> Checked<Reviewed> {
    let mut edges = Vec::new();
    let mut conditions = Vec::new();
    for edge in &step.outgoing {
        let condition = p.routes[edge].condition.as_ref();
        let otherwise = step.default.as_ref() == Some(edge);
        match condition {
            Some(condition) if !otherwise => {
                edges.push(edge);
                conditions.push(&condition.parsed);
            }
            None if otherwise => {}
            _ => {
                return Err(problem(
                    "condition.path",
                    edge,
                    &format!("At {}: every path needs a condition, except the otherwise path, which has none.", step.id),
                    "Add a condition to this path, or name it as the default flow of the gateway without a condition.",
                ))
            }
        }
    }
    let default = step.default.as_ref();
    if let Some(edge) = default.filter(|edge| !step.outgoing.contains(edge)) {
        return Err(problem(
            "condition.path",
            &step.id,
            &format!(
                "At {}: the otherwise path {edge} does not leave this gateway.",
                step.id
            ),
            "Name one of the paths of this gateway as its default flow.",
        ));
    }
    let review = feel::review(&conditions, default.is_some(), |name| {
        available(state, name).and_then(domain)
    })
    .map_err(|finding| unproven(step, &edges, finding))?;
    let mut reviewed = Reviewed::default();
    for (edge, exit) in edges.iter().zip(review.exits) {
        reviewed.exits.insert((*edge).clone(), exit);
    }
    if let (Some(edge), Some(exit)) = (default, review.otherwise) {
        reviewed.exits.insert(edge.clone(), exit);
    }
    for overlap in review.overlaps {
        reviewed
            .earlier
            .entry(edges[overlap.passed_over].clone())
            .or_default()
            .insert(edges[overlap.taken].clone(), overlap.example);
    }
    Ok(reviewed)
}

fn unproven(step: &Step, edges: &[&String], finding: feel::Finding) -> Diagnostic {
    let id = &step.id;
    match finding {
        feel::Finding::Condition(error) => refused(id, id, &error),
        feel::Finding::TooLarge(size) => {
            let values: Vec<_> = size
                .values
                .iter()
                .map(|(name, classes)| format!("{name} ({classes})"))
                .collect();
            problem(
                "condition.size",
                id,
                &format!(
                    "At {id}: the conditions tell apart too many combinations of values. Different cases for each value: {}.",
                    values.join(", ")
                ),
                "Compare fewer values in one gateway. Use a second gateway or a decision table for the others.",
            )
        }
        feel::Finding::Never {
            path: Some(path),
            covered: true,
        } => problem(
            "condition.path",
            edges[path],
            &format!(
                "At {id}: the path {} is never taken. The paths before it take all of its values.",
                edges[path]
            ),
            "List this path earlier in the gateway, change its condition or remove it.",
        ),
        feel::Finding::Never {
            path: Some(path), ..
        } => problem(
            "condition.path",
            edges[path],
            &format!(
                "At {id}: the condition of {} is never true for the declared values.",
                edges[path]
            ),
            "Compare with a value that the field can have, or remove the path.",
        ),
        feel::Finding::Never { path: None, .. } => problem(
            "condition.path",
            step.default.as_ref().unwrap_or(id),
            &format!(
                "At {id}: the otherwise path is never taken. The conditions take every value."
            ),
            "Remove the otherwise path or make a condition narrower.",
        ),
        feel::Finding::Unanswered {
            path,
            missing,
            example,
        } => {
            let named: Vec<_> = missing
                .iter()
                .map(|name| format!("{name} = null"))
                .collect();
            let mut d = problem(
                "condition.missing",
                edges[path],
                &format!(
                    "At {id}: the condition of {} has no answer if {} is missing.",
                    edges[path],
                    missing.join(" or ")
                ),
                &format!("Add a path with the condition {}.", named.join(" or ")),
            );
            d.counterexample = Some(counterexample(&example));
            d
        }
        feel::Finding::Uncovered { example } => {
            let mut d = problem(
                "condition.path",
                id,
                &format!("At {id}: no path is taken if {}.", described(&example)),
                "Add an otherwise path, which is the default flow of the gateway, or a condition for this case.",
            );
            d.counterexample = Some(counterexample(&example));
            d
        }
    }
}

impl Process {
    /// The one choice whose codes the paths of a gateway compare. The order
    /// of such paths has no meaning, because one code takes one path.
    pub fn switch(&self, step: &Step) -> Option<&str> {
        let mut cases = step
            .outgoing
            .iter()
            .filter_map(|edge| self.routes[edge].condition.as_ref())
            .map(Condition::code_case);
        let (field, _) = cases.next()??;
        cases
            .all(|case| case.is_some_and(|(other, _)| other == field))
            .then_some(field)
    }

    /// Whether the order of the paths decides. The outgoing paths of such a
    /// step are kept in the order in which they are asked.
    pub(crate) fn asks_in_order(&self, step: &Step) -> bool {
        self.switch(step).is_none()
            && step
                .outgoing
                .iter()
                .any(|edge| self.routes[edge].condition.is_some())
    }

    /// The path that a gateway takes for these values.
    pub(crate) fn choose<'a>(&self, step: &'a Step, values: &Index<Value>) -> Checked<&'a String> {
        let paths: Vec<_> = step
            .outgoing
            .iter()
            .filter_map(|edge| Some((edge, self.routes[edge].condition.as_ref()?)))
            .collect();
        let failed = |error: feel::Error| {
            problem(
                "condition.value",
                &step.id,
                &format!("At {}: {}", step.id, error.message()),
                error.fix(),
            )
        };
        let mut world = BTreeMap::new();
        for (_, condition) in &paths {
            condition.observe(values, &mut world).map_err(failed)?;
        }
        let conditions: Vec<_> = paths.iter().map(|(_, c)| &c.parsed).collect();
        let chosen = match feel::choose(&conditions, &world).map_err(failed)? {
            feel::Choice::Path(path) => Some(paths[path].0),
            feel::Choice::Otherwise => step.default.as_ref(),
            feel::Choice::Unanswered { .. } => None,
        };
        chosen.ok_or_else(|| {
            problem(
                "condition.value",
                &step.id,
                &format!("At {}: these values take no path.", step.id),
                "Supply every value that the earlier steps promise.",
            )
        })
    }
}

impl Plan {
    /// Advice about paths whose conditions can be true together. The plan is
    /// correct: the order of the paths decides.
    pub(crate) fn overlaps(&self) -> Vec<Diagnostic> {
        let mut hints = Vec::new();
        for p in self.processes.values() {
            for route in p.routes.values() {
                let earlier = route.condition.iter().flat_map(|c| &c.earlier);
                for (winner, example) in earlier {
                    let message = format!(
                        "At {}: both {winner} and {} are true if {}. The gateway takes {winner}, because it is asked first.",
                        route.source,
                        route.id,
                        described(example)
                    );
                    let mut hint = Diagnostic::from(
                        Finding::warning(
                            "flow.condition.overlap",
                            format!("/{}", route.id),
                            message,
                            "Keep this if the order is intended. Otherwise change the order of the paths in the gateway or make a condition narrower.",
                        )
                        .into_advisory(),
                    );
                    hint.object_id.clone_from(&route.id);
                    hint.field.clone_from(&route.id);
                    hint.counterexample = Some(counterexample(example));
                    hints.push(hint.at(&p.definition.file));
                }
            }
        }
        hints
    }
}
