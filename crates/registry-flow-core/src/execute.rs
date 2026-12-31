// SPDX-License-Identifier: Apache-2.0
use crate::{
    fields::{local, validate},
    local::execute as run_local,
    problem, Call, Checked, Diagnostic, Fields, FlowExample, Index, Kind, Mapping, Plan, Project,
    Step,
};
use registry_platform_yaml::{escape_pointer_segment as pointer_key, Expect, Reader};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Protected execution state. Contains mapped business fields. Never record the
/// whole value in orchestration history, logs or an unfiltered status response.
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Progress {
    // Ephemeral report detail, excluded from receipts, checkpoints and replay.
    #[serde(skip)]
    pub(crate) exercised: std::collections::BTreeSet<crate::simulation::Alternative>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    pub output: Value,
    pub route: Vec<String>,
    pub calls: Vec<Call>,
    pub disclosures: Index<Value>,
    pub rule: Index<String>,
    /// Rich v2 uses preserve selection order, including empty selections.
    /// The original single-code UNIQUE field above stays wire-compatible.
    #[serde(
        rename = "matchedRules",
        default,
        skip_serializing_if = "Index::is_empty"
    )]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub matched_rules: Index<Vec<String>>,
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
    /// Only the checked operation's recipient projection crosses an owner boundary.
    /// Keep the complete observation in its originating scope for other approved uses.
    pub(crate) fn operation_values(
        &self,
        process: &crate::Process,
        step: &Step,
        observed: &Index<Value>,
        inputs: &Fields,
    ) -> Checked<Value> {
        let mut mapped = project(step, observed, Some(inputs))?;
        if self.composition.is_some() {
            for (name, to) in inputs {
                if to.kind != crate::Type::Collection {
                    continue;
                }
                let Some(Mapping::From(path)) = step.inputs.get(name) else {
                    continue;
                };
                let Some(from) =
                    crate::local::source_field(self, process, path).filter(|f| f.is_nested())
                else {
                    continue;
                };
                if let Some(selected) = crate::nested::project(
                    from,
                    observed.get(path),
                    to,
                    &format!("{}.{name}", step.id),
                )? {
                    mapped.insert(name.clone(), selected.value);
                }
            }
        }
        let values = json!(mapped);
        validate(inputs, &values, &step.id)?;
        Ok(values)
    }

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
    /// The declared field that keeps `input` from starting `process`, as a
    /// pointer of field names. A field inside a list is named without its row.
    /// The pointer is empty when no declared field is at fault, for example
    /// because the input has a field that the process does not declare. The
    /// name of that field belongs to the caller and is not repeated.
    pub fn refused_input_field(&self, process: &str, input: &Value) -> Option<String> {
        let p = self.processes.get(process)?;
        if validate(&p.input, input, &p.start).is_ok() {
            return None;
        }
        let declared = input
            .as_object()
            .map_or_else(serde_json::Map::new, |fields| {
                fields
                    .iter()
                    .filter(|(name, _)| p.input.contains_key(*name))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect()
            });
        let refused = validate(&p.input, &Value::Object(declared), &p.start).err();
        Some(
            refused
                .and_then(|finding| Some(finding.field.strip_prefix(&*p.start)?.replace('.', "/")))
                .unwrap_or_default(),
        )
    }

    pub fn advance(
        &self,
        process: &str,
        input: &Value,
        responses: &Index<Value>,
    ) -> Checked<Progress> {
        let p = self.processes.get(process).ok_or_else(|| invalid(""))?;
        validate(&p.input, input, &p.start)?;
        let mut result = Progress {
            exercised: Default::default(),
            next: None,
            end: None,
            output: json!({}),
            route: Vec::new(),
            calls: Vec::new(),
            disclosures: Index::new(),
            rule: Index::new(),
            matched_rules: Index::new(),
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
                    Kind::Local | Kind::Decide => {
                        let values = if step.kind == Kind::Local {
                            run_local(self, p, step, &observed, &mut result)?
                        } else {
                            let decision = &self.decisions[&step.reference];
                            let inputs = project(step, &observed, None)?;
                            decision.apply(&inputs, current, &mut result, None)?
                        };
                        for (name, value) in values {
                            let key = format!("{current}.{name}");
                            if !matches!(step.local, Some(crate::local::Local::Script(_))) {
                                result.values.insert(key.clone(), value.clone());
                            }
                            observed.insert(key, value);
                        }
                        None
                    }
                    Kind::Service | Kind::User => {
                        let operation = self.operation(step).ok_or_else(|| invalid(current))?;
                        let values =
                            self.operation_values(p, step, &observed, &operation.inputs)?;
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
                                p.routes[*edge]
                                    .condition
                                    .as_ref()
                                    .is_some_and(|c| c.holds(|field| observed.get(field)))
                            })
                            .or(step.default.as_ref());
                        if selected.is_none() {
                            return Err(invalid(current));
                        }
                        None
                    }
                    Kind::Merge | Kind::Timer => None,
                    Kind::Fork
                    | Kind::Join
                    | Kind::Callable
                    | Kind::Call
                    | Kind::Wait
                    | Kind::Recheck => return Err(invalid(current)),
                    Kind::End => {
                        result.output = json!(project(step, &observed, None)?);
                        result.end = Some(step.id.clone());
                        result.cover(p, step, None, &observed);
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
            result.cover(p, step, Some(edge), &observed);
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
    ordered: Option<(String, String)>,
) -> Diagnostic {
    if let Some((pointer, message)) = ordered {
        let mut d = problem(
            "example.mismatch",
            field,
            &message,
            "Run flow test --trace and compare the selected route, rules and field mappings before changing the expectation.",
        );
        d.finding.path = pointer;
        return d;
    }
    let message = match (expected, actual) {
        (Some(Value::String(a)), Some(Value::String(b))) if show_codes && local(a) && local(b) => {
            format!("Expected {a}, received {b}")
        }
        (None, None) if field == "route" => {
            "The simulated route differs from the expected route.".into()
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
    pointer: Option<&str>,
) {
    let (Some(a), Some(b)) = (expected.as_object(), actual.as_object()) else {
        errors.push(difference(
            prefix,
            Some(expected),
            Some(actual),
            false,
            pointer.map(|p| (p.into(), format!("Expected an object for {prefix}."))),
        ));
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
                pointer.map(|p| {
                    let reason = match (a.contains_key(key), b.contains_key(key)) {
                        (true, false) => "is missing",
                        (false, true) => "was not expected",
                        _ => "differs from the expectation",
                    };
                    (
                        format!("{p}/{}", pointer_key(key)),
                        format!("At {prefix}, the field {key} {reason}."),
                    )
                }),
            ));
            if pointer.is_some() {
                break;
            }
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

    fn compare(
        &self,
        p: &Progress,
        plan: &Plan,
        ordered: bool,
        asserted: &Index<Value>,
    ) -> Vec<Diagnostic> {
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
                ordered.then(|| {
                    (
                        "/expect/end".into(),
                        format!(
                            "The simulation ended at {}.",
                            p.end.as_deref().unwrap_or("a pending step")
                        ),
                    )
                }),
            ))
        }
        if let Some(expected) = expect.route.as_ref().filter(|route| *route != &p.route) {
            let first = ordered.then(|| {
                let i = expected
                    .iter()
                    .zip(&p.route)
                    .take_while(|(a, b)| a == b)
                    .count();
                let n = i + 1;
                let message = if let Some(step) = p.route.get(i) {
                    format!(
                        "The first route difference is at step {n}. The simulation reached {step}."
                    )
                } else {
                    format!("The simulation ended before step {n} of the expected route.")
                };
                (format!("/expect/route/{i}"), message)
            });
            errors.push(difference("route", None, None, false, first))
        }
        for (k, v) in &expect.rule {
            if p.rule.get(k) != Some(v) {
                errors.push(difference(
                    &format!("{k}.rule"),
                    Some(&json!(v)),
                    p.rule.get(k).map(|v| json!(v)).as_ref(),
                    true,
                    ordered.then(|| {
                        (
                            format!("/expect/rule/{}", pointer_key(k)),
                            p.rule.get(k).map_or_else(
                                || "No rule matched at the expected step.".into(),
                                |rule| format!("At {k}, the simulation matched rule {rule}."),
                            ),
                        )
                    }),
                ))
            }
        }
        for (k, v) in &expect.values {
            let observed = p.values.get(k).or_else(|| asserted.get(k));
            if observed != Some(v) {
                let derived = k
                    .split_once('.')
                    .is_some_and(|(id, _)| p.rule.contains_key(id));
                errors.push(difference(
                    k,
                    Some(v),
                    observed,
                    derived,
                    ordered.then(|| {
                        (
                            format!("/expect/values/{}", pointer_key(k)),
                            if observed.is_some() {
                                format!("The observed field {k} differs from the expectation.")
                            } else {
                                "The expected field was not observed on this route.".into()
                            },
                        )
                    }),
                ))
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
                let pointer = ordered.then(|| format!("/expect/disclosures/{}", pointer_key(id)));
                match (a.as_ref(), b) {
                    (Some(expected), Some(actual)) => compare_map(
                        id,
                        expected,
                        actual,
                        &BTreeSet::new(),
                        &mut errors,
                        pointer.as_deref(),
                    ),
                    _ => errors.push(difference(
                        &format!("{id}.disclosure"),
                        a.as_ref(),
                        b,
                        false,
                        pointer.map(|p| {
                            (p, "The disclosed steps differ from the expectation.".into())
                        }),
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
            ordered.then_some("/expect/output"),
        );
        let prior_errors = errors.len();
        for i in 0..expect.calls.len().max(p.calls.len()) {
            // Once the calls diverge, comparing subsequent positions may
            // compare unrelated requests and obscure the first difference.
            if ordered && errors.len() > prior_errors {
                break;
            }
            let (Some(a), Some(b)) = (expect.calls.get(i), p.calls.get(i)) else {
                errors.push(difference(
                    &format!("calls.{i}"),
                    expect.calls.get(i).map(|_| &Value::Null),
                    p.calls.get(i).map(|_| &Value::Null),
                    false,
                    ordered.then(|| {
                        (
                            format!("/expect/calls/{i}"),
                            p.calls.get(i).map_or_else(
                                || format!("Expected call {} did not occur.", i + 1),
                                |c| {
                                    format!(
                                        "Unexpected call {} to {} at {}.",
                                        i + 1,
                                        c.operation,
                                        c.step
                                    )
                                },
                            ),
                        )
                    }),
                ));
                continue;
            };
            let at = &b.step;
            if ordered {
                if let Some((field, _)) = [
                    ("step", a.step != b.step),
                    ("operation", a.operation != b.operation),
                    ("policy", a.policy != b.policy),
                    ("initiator", a.initiator != b.initiator),
                    ("deadlineSeconds", a.deadline_seconds != b.deadline_seconds),
                ]
                .into_iter()
                .find(|(_, differs)| *differs)
                {
                    errors.push(difference(
                        &format!("{at}.call"),
                        None,
                        None,
                        false,
                        Some((
                            format!("/expect/calls/{i}/{field}"),
                            format!(
                                "Call {} to {} at {at} differs in {field}.",
                                i + 1,
                                b.operation
                            ),
                        )),
                    ));
                    break;
                }
            }
            if a.step != b.step {
                errors.push(difference(
                    &format!("calls.{i}.step"),
                    Some(&json!(a.step)),
                    Some(&json!(b.step)),
                    true,
                    None,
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
            compare_map(
                at,
                &a.values,
                &b.values,
                &codes,
                &mut errors,
                ordered
                    .then(|| format!("/expect/calls/{i}/values"))
                    .as_deref(),
            );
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
            let mut asserted = Index::new();
            let simulated = match self.timelines.get(file) {
                Some(t) => example.ordered(
                    &self.plan,
                    t,
                    result.trace.entry(file.clone()).or_default(),
                    &mut asserted,
                ),
                None => example.simulate(&self.plan),
            };
            let findings = match simulated {
                Ok(progress) => {
                    let findings = example.compare(
                        &progress,
                        &self.plan,
                        self.timelines.contains_key(file),
                        &asserted,
                    );
                    result.examples.insert(file.clone(), progress);
                    findings
                }
                Err(d) => vec![d],
            };
            // Only a failed ordered example needs source locations. Resolve
            // them from the original in-memory source using the shared reader.
            let document = if !findings.is_empty() && self.timelines.contains_key(file) {
                self.sources().get(file).and_then(|bytes| {
                    Reader::new(file)
                        .with_hook(&mut registry_platform_config::AuthoredExpressions)
                        .read(bytes, &Expect::one(&crate::EXAMPLE_V2_FORMAT))
                        .ok()
                })
            } else {
                None
            };
            result
                .diagnostics
                .extend(findings.into_iter().take(100).map(|d| {
                    let mut d = d.at(file);
                    if let Some(doc) = &document {
                        // Missing fields and extra calls are located at the
                        // nearest container that was actually written.
                        let mut path = d.path.as_str();
                        while doc.span_of(path).is_none() {
                            let Some((parent, _)) = path.rsplit_once('/') else {
                                break;
                            };
                            path = parent;
                        }
                        if let Some(span) = doc.span_of(path) {
                            d.finding.path = path.into();
                            if let Some(source) = &mut d.finding.source {
                                source.line = Some(span.start.line);
                                source.column = Some(span.start.column);
                            }
                        }
                    }
                    d.examples.push(file.clone());
                    d
                }));
        }
        result
    }
}
