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
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Progress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    pub output: Value,
    pub route: Vec<String>,
    pub calls: Vec<Call>,
    pub disclosures: Index<Value>,
    pub rule: Index<String>,
    pub values: Index<Value>,
    pub clock: Vec<crate::ClockAdvance>,
}

pub(crate) fn invalid(id: &str) -> Diagnostic {
    problem(
        "execution.unexpected",
        id,
        "The observation is unavailable or does not belong to this execution.",
        "Use verified observations for this exact step, operation and run.",
    )
}
pub(crate) fn project(
    step: &Step,
    values: &Index<Value>,
    inputs: Option<&Fields>,
) -> Checked<Index<Value>> {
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
    /// Check a machine request against the configured caller list and closed
    /// start projection. The host authenticates the role, issuer and audience.
    /// Events require their separate authenticated event-source admission.
    pub fn validate_admission(&self, process: &str, role: &str, input: &Value) -> Checked<()> {
        if !self.admits_machine_role(process, role) {
            return Err(problem(
                "admission.role",
                "",
                "The request is not admitted for this caller.",
                "Use an authenticated machine with a listed caller role for this request.",
            ));
        }
        let p = &self.processes[process];
        validate(&p.input, input, &p.start)
    }

    /// Format the business part of the call just returned by advance. This is
    /// not an admission function. Never accept a call from an external client.
    /// Keep actor, evidence, deadline and destination in the protected binding.
    pub fn invocation(&self, process: &str, call: &Call) -> Checked<Value> {
        let p = self.processes.get(process).ok_or_else(|| invalid(""))?;
        let step = p.steps.get(&call.step).ok_or_else(|| invalid(""))?;
        let operation = self.operation(step).ok_or_else(|| invalid(&step.id))?;
        if !matches!(step.kind, Kind::Service | Kind::User)
            || call.operation != step.reference
            || call.policy.as_ref() != step.settings.get("policy")
            || call.deadline_seconds != p.timers.get(&step.id).map(|t| t.seconds)
            || call.initiator.is_some() != step.initiator.is_some()
        {
            return Err(invalid(&step.id));
        }
        validate(&operation.inputs, &call.values, &step.id)?;
        let mut business = json!(step.settings);
        business["step"] = json!(step.id);
        business["operation"] = json!(step.reference);
        business["values"] = call.values.clone();
        Ok(business)
    }

    /// Strictly read the original admitted projection before identity hashing.
    /// Calling advance with a deserialized Value alone cannot detect duplicates.
    pub fn parse_input(&self, process: &str, bytes: &[u8]) -> Checked<Value> {
        use registry_platform_canonical_json::{parse_json_strict_within, ParseLimits};
        let p = self.processes.get(process).ok_or_else(|| invalid(""))?;
        let fail = || {
            problem("input.json",&p.start,"The input is not a bounded, exact JSON projection.","Use a closed JSON object within 1 MiB and avoid duplicate keys or rounded numbers.")
        };
        if bytes.len() > 1_048_576 {
            return Err(fail());
        }
        let input = parse_json_strict_within(
            bytes,
            ParseLimits {
                memory: 8 * 1_048_576,
                depth: 8,
            },
        )
        .map_err(|_may_quote_start_input| fail())?;
        validate(&p.input, &input, &p.start)?;
        Ok(input)
    }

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
            disclosures: Index::new(),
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
            let fields =
                match step.kind {
                    Kind::Request | Kind::Event => Some(input),
                    Kind::Local => {
                        let values = crate::local::execute(self, step, &observed, &mut result)?;
                        for (key, value) in values {
                            let name = format!("{current}.{key}");
                            result.values.insert(name.clone(), value.clone());
                            observed.insert(name, value);
                        }
                        None
                    }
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
                        result.disclosures.insert(step.id.clone(),json!({
                        "operation":step.reference,"recipient":operation.recipient,
                        "purpose":operation.purpose,"settings":step.settings,
                        "fields":call.values.as_object().unwrap().keys().collect::<Vec<_>>(),
                        "verifiedInitiator":call.initiator.is_some()
                    }));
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
                    Kind::Callable | Kind::Call | Kind::Wait => return Err(invalid(current)),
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
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub trace: Index<Vec<String>>,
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
        // Only project explicitly asserted simulated observations. The live
        // replay API never copies arbitrary receipts into its value report.
        for key in self.expect.values.keys() {
            if let Some(value) = key
                .split_once('.')
                .and_then(|(id, field)| self.responses.get(id)?.get(field))
            {
                p.values.insert(key.clone(), value.clone());
            }
        }
        let mut previous = 0;
        let mut seconds = 0u32;
        if self.clock.len() > 64 {
            return Err(invalid(&self.process));
        }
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
            // Advancing the example clock alone must leave this call pending.
            // Only the supplied, typed owner observation may move it forward.
            if index != previous || p.clock.is_empty() {
                let recorded = p.calls[..index]
                    .iter()
                    .filter_map(|call| {
                        self.responses
                            .get(&call.step)
                            .map(|r| (call.step.clone(), r.clone()))
                    })
                    .collect();
                let waiting = plan.advance(&self.process, &self.input, &recorded)?;
                if waiting.next.as_ref().map(|c| c.step.as_str()) != Some(tick.step.as_str()) {
                    return Err(invalid(&tick.step));
                }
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
                p.end.as_ref().map(|end| json!(end)).as_ref(),
                true,
            ))
        }
        if expect.route.as_ref().is_some_and(|route| route != &p.route) {
            errors.push(problem(
                "example.mismatch",
                "route",
                "The simulated route differs from the expected route.",
                "Compare the sequence of steps with the example before changing the expectation.",
            ))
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
                let derived = k
                    .split_once('.')
                    .is_some_and(|(id, _)| p.rule.contains_key(id));
                errors.push(difference(k, Some(v), p.values.get(k), derived))
            }
        }
        if let Some(disclosures) = &expect.disclosures {
            for id in disclosures
                .keys()
                .chain(p.disclosures.keys())
                .collect::<BTreeSet<_>>()
            {
                let a = disclosures.get(id).map(|d| json!(d));
                let b = p.disclosures.get(id);
                match (a.as_ref(), b) {
                    (Some(expected), Some(actual)) => {
                        compare_map(id, expected, actual, &BTreeSet::new(), &mut errors)
                    }
                    _ => errors.push(difference(
                        &format!("{id}.disclosure"),
                        a.as_ref(),
                        b,
                        false,
                    )),
                }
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
            if a.step != b.step {
                errors.push(difference(
                    &format!("calls.{i}.step"),
                    Some(&json!(a.step)),
                    Some(&json!(b.step)),
                    true,
                ));
                // Comparing inputs across different steps would report
                // unrelated fields as missing or unexpected.
                continue;
            }
            for (name, differs) in [
                ("operation", a.operation != b.operation),
                ("policy", a.policy != b.policy),
                ("initiator", a.initiator != b.initiator),
                ("deadlineSeconds", a.deadline_seconds != b.deadline_seconds),
            ] {
                if differs {
                    errors.push(problem(
                        "example.mismatch",
                        &format!("{at}.{name}"),
                        "The simulated call differs from the expected call.",
                        "Check this field against the provider and the process mapping.",
                    ));
                }
            }
            if a.operation != b.operation {
                continue;
            }
            let codes = process
                .steps
                .get(at)
                .into_iter()
                .flat_map(|s| &s.inputs)
                .filter(|(_, mapping)| {
                    mapping
                        .source()
                        .and_then(|s| s.split_once('.'))
                        .is_some_and(|(id, _)| p.rule.contains_key(id))
                })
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
            let simulated = match self.timelines.get(file) {
                Some(t) => {
                    example.ordered(&self.plan, t, result.trace.entry(file.clone()).or_default())
                }
                None => example.simulate(&self.plan),
            };
            let findings = match simulated {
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
