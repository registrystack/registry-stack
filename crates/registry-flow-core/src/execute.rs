// SPDX-License-Identifier: Apache-2.0
use crate::{
    fields::validate, problem, Call, Checked, Diagnostic, Fields, FlowExample, Index, Kind,
    Mapping, Plan, Project, Step,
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

    /// Format the business part of a checked call. This is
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
    /// Starting from a deserialized Value alone cannot detect duplicates.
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

fn difference(field: &str, (pointer, message): (String, String)) -> Diagnostic {
    let mut d = problem(
            "example.mismatch",
            field,
            &message,
            "Run flow test --trace and compare the selected route, rules and field mappings before changing the expectation.",
        );
    d.finding.path = pointer;
    d
}
fn compare_map(
    prefix: &str,
    expected: &Value,
    actual: &Value,
    errors: &mut Vec<Diagnostic>,
    pointer: &str,
) {
    let (Some(a), Some(b)) = (expected.as_object(), actual.as_object()) else {
        errors.push(difference(
            prefix,
            (pointer.into(), format!("Expected an object for {prefix}.")),
        ));
        return;
    };
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        if a.get(key) != b.get(key) {
            let name = format!("{prefix}.{key}");
            let reason = match (a.contains_key(key), b.contains_key(key)) {
                (true, false) => "is missing",
                (false, true) => "was not expected",
                _ => "differs from the expectation",
            };
            errors.push(difference(
                &name,
                (
                    format!("{pointer}/{}", pointer_key(key)),
                    format!("At {prefix}, the field {key} {reason}."),
                ),
            ));
            break;
        }
    }
}

impl FlowExample {
    fn compare(&self, p: &Progress, asserted: &Index<Value>) -> Vec<Diagnostic> {
        let mut errors = Vec::new();
        let expect = &self.expect;
        if let Some(next) = &p.next {
            errors.push(invalid(&next.step));
        }
        if p.end.as_deref() != Some(expect.end.as_str()) {
            errors.push(difference(
                "end",
                (
                    "/expect/end".into(),
                    format!(
                        "The simulation ended at {}.",
                        p.end.as_deref().unwrap_or("a pending step")
                    ),
                ),
            ))
        }
        if let Some(expected) = expect.route.as_ref().filter(|route| *route != &p.route) {
            let first = {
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
            };
            errors.push(difference("route", first))
        }
        for (k, v) in &expect.rule {
            if p.rule.get(k) != Some(v) {
                errors.push(difference(
                    &format!("{k}.rule"),
                    (
                        format!("/expect/rule/{}", pointer_key(k)),
                        p.rule.get(k).map_or_else(
                            || "No rule matched at the expected step.".into(),
                            |rule| format!("At {k}, the simulation matched rule {rule}."),
                        ),
                    ),
                ))
            }
        }
        for (k, v) in &expect.values {
            let observed = p.values.get(k).or_else(|| asserted.get(k));
            if observed != Some(v) {
                errors.push(difference(
                    k,
                    (
                        format!("/expect/values/{}", pointer_key(k)),
                        if observed.is_some() {
                            format!("The observed field {k} differs from the expectation.")
                        } else {
                            "The expected field was not observed on this route.".into()
                        },
                    ),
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
                let pointer = format!("/expect/disclosures/{}", pointer_key(id));
                match (a.as_ref(), b) {
                    (Some(expected), Some(actual)) => {
                        compare_map(id, expected, actual, &mut errors, &pointer)
                    }
                    _ => errors.push(difference(
                        &format!("{id}.disclosure"),
                        (
                            pointer,
                            "The disclosed steps differ from the expectation.".into(),
                        ),
                    )),
                }
            }
        }
        compare_map(
            expect.end.as_str(),
            &expect.output,
            &p.output,
            &mut errors,
            "/expect/output",
        );
        let prior_errors = errors.len();
        for i in 0..expect.calls.len().max(p.calls.len()) {
            // Once the calls diverge, comparing subsequent positions may
            // compare unrelated requests and obscure the first difference.
            if errors.len() > prior_errors {
                break;
            }
            let (Some(a), Some(b)) = (expect.calls.get(i), p.calls.get(i)) else {
                errors.push(difference(
                    &format!("calls.{i}"),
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
                    ),
                ));
                continue;
            };
            let at = &b.step;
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
                    (
                        format!("/expect/calls/{i}/{field}"),
                        format!(
                            "Call {} to {} at {at} differs in {field}.",
                            i + 1,
                            b.operation
                        ),
                    ),
                ));
                break;
            }
            compare_map(
                at,
                &a.values,
                &b.values,
                &mut errors,
                &format!("/expect/calls/{i}/values"),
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
            let simulated = self
                .timelines
                .get(file)
                .ok_or_else(|| invalid(file))
                .and_then(|t| {
                    example.ordered(
                        &self.plan,
                        t,
                        result.trace.entry(file.clone()).or_default(),
                        &mut asserted,
                    )
                });
            let findings = match simulated {
                Ok(progress) => {
                    let findings = example.compare(&progress, &asserted);
                    result.examples.insert(file.clone(), progress);
                    findings
                }
                Err(d) => vec![d],
            };
            // Only a failed ordered example needs source locations. Resolve
            // them from the original in-memory source using the shared reader.
            let document = if !findings.is_empty() {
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
