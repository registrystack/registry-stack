// SPDX-License-Identifier: Apache-2.0
use crate::{
    fields::{local, validate},
    problem, Call, Checked, Diagnostic, Fields, FlowExample, Index, Kind, Mapping, Plan, Project,
    Step,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Protected execution state. Contains mapped business fields. Never record the
/// whole value in orchestration history, logs or an unfiltered status response.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Progress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    pub output: Value,
    pub route: Vec<String>,
    pub calls: Vec<Call>,
    pub rule: Index<String>,
    pub values: Index<Value>,
    pub clock: Vec<crate::ClockAdvance>,
}

fn invalid(id: &str) -> Diagnostic {
    problem(
        "execution.unexpected",
        id,
        "The observation is unavailable or does not belong to this execution.",
        "Use verified observations for this exact step, operation and run.",
    )
}
fn project(step: &Step, values: &Index<Value>, inputs: Option<&Fields>) -> Checked<Index<Value>> {
    let mut mapped = Index::new();
    for (name, source) in &step.inputs {
        let value = match source {
            Mapping::From(key) => values.get(key).cloned(),
            Mapping::Value(s) => Some(
                inputs
                    .and_then(|m| m.get(name))
                    .and_then(|f| f.literal(s))
                    .ok_or_else(|| invalid(&step.id))?,
            ),
        };
        if let Some(value) = value {
            mapped.insert(name.clone(), value);
        }
    }
    Ok(mapped)
}

impl Plan {
    /// Deterministically replay protected inputs and verified observations to
    /// the first outstanding activity or named end. Missing evidence is a wait.
    /// No local clock, retry, credential lookup or dispatch occurs here.
    pub fn advance(
        &self,
        process: &str,
        input: &Value,
        responses: &Index<Value>,
    ) -> Checked<Progress> {
        let p = self.processes.get(process).ok_or_else(|| invalid(""))?;
        validate(&p.input, input, &p.start)?;
        let mut result = Progress {
            next: None,
            end: None,
            output: json!({}),
            route: Vec::new(),
            calls: Vec::new(),
            rule: Index::new(),
            values: Index::new(),
            clock: Vec::new(),
        };
        let mut current = p.start.as_str();
        let mut observed = Index::new();
        let mut used = 0;
        for _ in 0..p.steps.len() {
            let step = &p.steps[current];
            result.route.push(step.id.clone());
            let mut selected = None;
            let fields = match step.kind {
                Kind::Request | Kind::Event => Some(input),
                Kind::Decide => {
                    let decision = &self.decisions[&step.reference];
                    let inputs = project(step, &observed, None)?;
                    let rule = decision.evaluate(&inputs)?;
                    let key = format!("{current}.{}", decision.output);
                    result.rule.insert(step.id.clone(), rule.id.clone());
                    result.values.insert(key.clone(), json!(rule.result));
                    observed.insert(key, json!(rule.result));
                    None
                }
                Kind::Service | Kind::User => {
                    let operation = self.operation(step).ok_or_else(|| invalid(current))?;
                    let values = json!(project(step, &observed, Some(&operation.inputs))?);
                    validate(&operation.inputs, &values, current)?;
                    let initiator = step
                        .initiator
                        .as_ref()
                        .map(|k| {
                            observed
                                .get(k)
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .ok_or_else(|| invalid(current))
                        })
                        .transpose()?;
                    let call = Call {
                        step: step.id.clone(),
                        operation: step.reference.clone(),
                        values,
                        policy: step.settings.get("policy").cloned(),
                        initiator,
                        deadline_seconds: p.timers.get(current).map(|t| t.seconds),
                    };
                    result.calls.push(call.clone());
                    let Some(response) = responses.get(current) else {
                        result.next = Some(call);
                        break;
                    };
                    used += 1;
                    if response == &json!({"status":"expired"}) {
                        let timer = p.timers.get(current).ok_or_else(|| invalid(current))?;
                        current = &timer.id;
                        continue;
                    }
                    validate(&operation.outputs, response, current)?;
                    for (returned, sent) in &operation.correlates {
                        if response
                            .get(returned)
                            .is_some_and(|v| Some(v) != call.values.get(sent))
                        {
                            return Err(invalid(current));
                        }
                    }
                    Some(response)
                }
                Kind::Split => {
                    selected = step
                        .outgoing
                        .iter()
                        .find(|edge| {
                            p.routes[*edge].condition.as_ref().is_some_and(|c| {
                                observed.get(&c.field).and_then(Value::as_str) == Some(&c.code)
                            })
                        })
                        .or(step.default.as_ref());
                    if selected.is_none() {
                        return Err(invalid(current));
                    }
                    None
                }
                Kind::Merge | Kind::Timer => None,
                Kind::End => {
                    result.output = json!(project(step, &observed, None)?);
                    result.end = Some(step.id.clone());
                    break;
                }
            };
            if let Some(obj) = fields.and_then(Value::as_object) {
                for (field, v) in obj {
                    observed.insert(format!("{current}.{field}"), v.clone());
                }
            }
            let edge = selected
                .or_else(|| step.outgoing.first())
                .ok_or_else(|| invalid(current))?;
            current = &p.routes[edge].target;
        }
        if responses.len() != used || result.next.is_none() && result.end.is_none() {
            return Err(invalid(&p.id));
        }
        Ok(result)
    }
}

#[derive(Debug, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestReport {
    pub examples: Index<Progress>,
    pub diagnostics: Vec<Diagnostic>,
}

fn difference(
    field: &str,
    expected: Option<&Value>,
    actual: Option<&Value>,
    show_codes: bool,
) -> Diagnostic {
    let message = match (expected, actual) {
        (Some(Value::String(a)), Some(Value::String(b))) if show_codes && local(a) && local(b) => {
            format!("Expected {a}, received {b}")
        }
        (None, _) => "Unexpected field or call".into(),
        (_, None) => "Expected field or call is absent".into(),
        _ => "The observed value differs from the expectation.".into(),
    };
    problem("example.mismatch",field,&message,"Compare the simulated route, rule and mapped values before approving an expectation change.")
}
fn compare_map(
    prefix: &str,
    expected: &Value,
    actual: &Value,
    codes: &BTreeSet<String>,
    errors: &mut Vec<Diagnostic>,
) {
    let (Some(a), Some(b)) = (expected.as_object(), actual.as_object()) else {
        errors.push(difference(prefix, Some(expected), Some(actual), false));
        return;
    };
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        if a.get(key) != b.get(key) {
            let name = format!("{prefix}.{key}");
            errors.push(difference(
                &name,
                a.get(key),
                b.get(key),
                codes.contains(&name),
            ));
        }
    }
}

impl FlowExample {
    fn simulate(&self, plan: &Plan) -> Checked<Progress> {
        let mut p = plan.advance(&self.process, &self.input, &self.responses)?;
        let process = &plan.processes[self.process.as_str()];
        let mut previous = 0;
        let mut seconds = 0u32;
        for tick in &self.clock {
            let index = p
                .calls
                .iter()
                .position(|c| c.step == tick.step.as_str())
                .ok_or_else(|| invalid(&tick.step))?;
            let step = &process.steps[tick.step.as_str()];
            let op = plan.operation(step).ok_or_else(|| invalid(&tick.step))?;
            if index < previous
                || tick.state == crate::Pending::Queued
                    && (op.activity != crate::Activity::SendMessage
                        || op.settings.get("evidence").map(String::as_str) != Some("delivered"))
            {
                return Err(invalid(&tick.step));
            }
            seconds = seconds
                .checked_add(tick.advance_seconds.get())
                .ok_or_else(|| invalid(&tick.step))?;
            if seconds > 31_536_000 {
                return Err(invalid(&tick.step));
            }
            previous = index;
            p.clock.push(tick.clone());
        }
        Ok(p)
    }

    fn compare(&self, p: &Progress, plan: &Plan) -> Vec<Diagnostic> {
        let mut errors = Vec::new();
        let expect = &self.expect;
        let process = &plan.processes[self.process.as_str()];
        if let Some(next) = &p.next {
            errors.push(invalid(&next.step));
        }
        if p.end.as_deref() != Some(expect.end.as_str()) {
            errors.push(difference(
                "end",
                Some(&json!(expect.end)),
                Some(&json!(p.end)),
                true,
            ))
        }
        if expect.route.as_ref().is_some_and(|route| route != &p.route) {
            errors.push(difference("route", None, None, false))
        }
        for (k, v) in &expect.rule {
            if p.rule.get(k) != Some(v) {
                errors.push(difference(
                    &format!("{k}.rule"),
                    Some(&json!(v)),
                    p.rule.get(k).map(|v| json!(v)).as_ref(),
                    true,
                ))
            }
        }
        for (k, v) in &expect.values {
            if p.values.get(k) != Some(v) {
                errors.push(difference(k, Some(v), p.values.get(k), true))
            }
        }
        compare_map(
            expect.end.as_str(),
            &expect.output,
            &p.output,
            &BTreeSet::new(),
            &mut errors,
        );
        for i in 0..expect.calls.len().max(p.calls.len()) {
            let (Some(a), Some(b)) = (expect.calls.get(i), p.calls.get(i)) else {
                errors.push(difference(
                    &format!("calls.{i}"),
                    expect.calls.get(i).map(|_| &Value::Null),
                    p.calls.get(i).map(|_| &Value::Null),
                    false,
                ));
                continue;
            };
            let at = &b.step;
            if a.step != b.step
                || a.operation != b.operation
                || a.policy != b.policy
                || a.initiator != b.initiator
                || a.deadline_seconds != b.deadline_seconds
            {
                errors.push(difference(
                    &format!("{at}.call"),
                    Some(&Value::Null),
                    Some(&Value::Null),
                    false,
                ))
            }
            let codes = process.steps[at]
                .inputs
                .iter()
                .filter(|(_, mapping)| mapping.source().is_some_and(|s| p.values.contains_key(s)))
                .map(|(name, _)| format!("{at}.{name}"))
                .collect();
            compare_map(at, &a.values, &b.values, &codes, &mut errors);
        }
        errors
    }
}

impl Project {
    /// Simulate only the project's invented responses. An omitted reply never
    /// fabricates success. Every call, field and destination is compared in order.
    pub fn test(&self) -> TestReport {
        let mut result = TestReport::default();
        for (file, example) in &self.examples {
            let findings = match example.simulate(&self.plan) {
                Ok(progress) => {
                    let findings = example.compare(&progress, &self.plan);
                    result.examples.insert(file.clone(), progress);
                    findings
                }
                Err(d) => vec![d],
            };
            result
                .diagnostics
                .extend(findings.into_iter().take(100).map(|d| {
                    let mut d = d.at(file);
                    d.examples.push(file.clone());
                    d
                }));
        }
        result
    }
}
