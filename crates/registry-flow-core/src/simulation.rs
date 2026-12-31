// SPDX-License-Identifier: Apache-2.0
//! Value-free accounting for one completed synthetic test run.
use crate::{
    problem, Diagnostic, Fields, Index, Kind, Plan, Process, Progress, Project, Step, TestReport,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Simulation {
    pub mode: &'static str,
    #[cfg_attr(feature = "schema", schemars(range(max = 0)))]
    pub live_calls: usize,
    #[cfg_attr(feature = "schema", schemars(range(max = 512)))]
    pub discovered: Option<usize>,
    #[cfg_attr(feature = "schema", schemars(range(max = 512)))]
    pub run: usize,
    #[cfg_attr(feature = "schema", schemars(range(max = 512)))]
    pub passed: usize,
    #[cfg_attr(feature = "schema", schemars(range(max = 512)))]
    pub failed: usize,
    #[cfg_attr(feature = "schema", schemars(range(max = 512)))]
    pub skipped: Option<usize>,
    pub results: Vec<ExampleResult>,
    pub coverage: Option<Coverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guide: Option<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExampleResult {
    pub mode: &'static str,
    pub file: String,
    pub process: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    /// Zero-based references into the supplied TestReport's diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<usize>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", schemars(rename = "SimulationStatus"))]
pub enum Status {
    Passed,
    Failed,
}

#[derive(Debug, Default, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Coverage {
    pub exercised: BTreeSet<Alternative>,
    pub untested: BTreeSet<Alternative>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Alternative {
    pub process: String,
    pub node: String,
    pub edge: Option<String>,
    pub code: Option<String>,
}

impl Simulation {
    /// Use when the loader could not establish the example inventory or graph.
    pub fn unknown() -> Self {
        Self {
            mode: "synthetic",
            live_calls: 0,
            discovered: None,
            run: 0,
            passed: 0,
            failed: 0,
            skipped: None,
            results: Vec::new(),
            coverage: None,
            guide: None,
        }
    }

    /// Supply the same project's completed Project::test. Each discovered file
    /// ran once, even when validation stopped before it could produce progress.
    pub fn capture(project: &Project, run: &TestReport) -> Self {
        if project.plan.processes.is_empty() {
            return Self::unknown();
        }
        let mut findings = BTreeMap::<&str, Vec<usize>>::new();
        for (index, diagnostic) in run.diagnostics.iter().enumerate() {
            findings.entry(&diagnostic.file).or_default().push(index);
        }
        let count = project.examples.len();
        let mut result = Self {
            discovered: Some(count),
            run: count,
            skipped: Some(0),
            coverage: Some(Coverage::inventory(&project.plan)),
            ..Self::unknown()
        };
        for (file, example) in &project.examples {
            let diagnostics = findings.remove(file.as_str()).unwrap_or_default();
            let (status, end) = if diagnostics.is_empty() {
                let Some(progress) = run.examples.get(file) else {
                    // No result and no finding cannot come from a completed run.
                    return Self::unknown();
                };
                result.passed += 1;
                if let Some(coverage) = &mut result.coverage {
                    for point in &progress.exercised {
                        if let Some(checked) = coverage.untested.take(point) {
                            coverage.exercised.insert(checked);
                        }
                    }
                }
                (Status::Passed, progress.end.clone())
            } else {
                result.failed += 1;
                (Status::Failed, None)
            };
            result.results.push(ExampleResult {
                mode: "synthetic",
                file: file.clone(),
                process: example.process.to_string(),
                status,
                end,
                diagnostics,
            });
        }
        result
    }
}

fn alternative(p: &Process, step: &Step, edge: Option<&str>, code: Option<&str>) -> Alternative {
    Alternative {
        process: p.id.clone(),
        node: step.id.clone(),
        edge: edge.map(str::to_owned),
        code: code.map(str::to_owned),
    }
}

impl Coverage {
    fn inventory(plan: &Plan) -> Self {
        let mut inventory = Self::default();
        for p in plan.processes.values() {
            for step in p.steps.values() {
                if step.kind == Kind::End {
                    inventory.untested.insert(alternative(p, step, None, None));
                }
                if p.rounds.contains_key(&step.id)
                    || step.kind == Kind::Split && step.exit_codes.is_empty()
                {
                    for edge in &step.outgoing {
                        inventory
                            .untested
                            .insert(alternative(p, step, Some(edge), None));
                    }
                }
                for (edge, codes) in &step.exit_codes {
                    for code in codes.iter() {
                        inventory.untested.insert(alternative(
                            p,
                            step,
                            Some(edge),
                            Some(code.as_str()),
                        ));
                    }
                }
                // A task with an event has two alternatives even without a gateway.
                if p.events(&step.id).next().is_some()
                    || matches!(step.kind, Kind::Timer | Kind::Recheck)
                {
                    inventory
                        .untested
                        .insert(alternative(p, step, Some(&step.outgoing[0]), None));
                }
            }
        }
        inventory
    }
}

// Record each actual routing choice at the shared transition. The report
// keeps only checked codes and node names, never the source observations.
impl Progress {
    pub(crate) fn cover(
        &mut self,
        p: &Process,
        step: &Step,
        edge: Option<&str>,
        observed: &Index<serde_json::Value>,
    ) {
        let code = match step.kind {
            Kind::End | Kind::Timer | Kind::Recheck => None,
            Kind::Merge if p.rounds.contains_key(&step.id) => None,
            Kind::Split if step.exit_codes.is_empty() => None,
            Kind::Split => step
                .outgoing
                .iter()
                .find_map(|route| p.routes[route].condition.as_ref())
                .and_then(|c| observed.get(&c.field))
                .and_then(serde_json::Value::as_str),
            _ if edge.is_some() && p.events(&step.id).next().is_some() => None,
            _ => return,
        };
        self.exercised.insert(alternative(p, step, edge, code));
    }
}

/// The `test` command can request this finding after discovery. Empty suites
/// do not change the checks used for building or verifying packages.
pub fn empty_diagnostic(project: &Project) -> Option<Diagnostic> {
    if !project.examples.is_empty() {
        return None;
    }
    let plan = &project.plan;
    let p = plan
        .processes
        .values()
        .find(|p| plan.callable(&p.id).is_none())
        .or_else(|| plan.processes.values().next())?;
    let ordered = plan.composition.is_some();
    let format = if ordered {
        crate::EXAMPLE_V2_FORMAT
    } else {
        crate::EXAMPLE_FORMAT
    };
    let registry_platform_yaml::EnvelopeRule::ApiVersionKind {
        api_versions: [version],
        ..
    } = format.envelope
    else {
        unreachable!("a Flow example has one version")
    };
    let instructions = if ordered {
        "Write events in order. Use step and response for a pending call or advanceSeconds for elapsed time. Use [] for no events."
    } else {
        "Key responses by the step of each call on your route. Use {} for no calls."
    };
    let mut action = format!(
        "Create examples/{}.json with kind {}, apiVersion {} and process {}. Supply synthetic input {}. {instructions}",
        p.id, format.kind, version.name, p.id, shape(&p.input),
    );
    let mut pending = vec![(p, String::new())];
    let mut seen = BTreeSet::new();
    'responses: while let Some((process, prefix)) = pending.pop() {
        if !seen.insert(&process.id) {
            continue;
        }
        for step in process.steps.values() {
            if action.len() > 4096 {
                action.push_str(" See flow inspect for the remaining response shapes.");
                break 'responses;
            }
            let path = format!("{prefix}{}", step.id);
            if step.kind == Kind::Call {
                pending.push((plan.processes.get(&step.reference)?, format!("{path}/")));
            } else if matches!(step.kind, Kind::User | Kind::Service) {
                let op = plan.operation(step)?;
                action.push_str(&format!(" For {path} supply {}.", shape(&op.outputs)));
                if process.timers.contains_key(&step.id) {
                    action.push_str(" For the timer exit, supply only status expired.");
                    if op.wait.is_none() {
                        action.push_str(" Elapsed time alone does not confirm expiry.");
                    }
                }
                if let Some(recheck) = process.rechecks.get(&step.id) {
                    action.push_str(&format!(
                        " For the condition exit, supply an answer of the repeated read at {path}/{}.",
                        recheck.step()
                    ));
                }
            }
        }
    }
    action.push_str(" Independently assert expect.calls in order with step, operation, values and any policy, initiator or deadlineSeconds. Use expect.disclosures to check recipient, purpose, settings and fields. Specify expect.route, expect.end and expect.output. Run flow test again.");
    Some(
        problem(
            "test.empty",
            "processes",
            "No examples were found. No simulations ran.",
            &action,
        )
        .at("flow.yaml"),
    )
}

fn shape(fields: &Fields) -> String {
    let mut parts = Vec::new();
    for (name, field) in fields {
        if parts.len() == 16 {
            parts.push("see flow inspect for remaining fields".into());
            break;
        }
        let mut text = format!(
            "{name} ({})",
            serde_json::json!(field.kind).as_str().unwrap_or_default()
        );
        if !field.codes.is_empty() {
            text.push_str(&format!(" in [{}]", codes(&field.codes)));
        }
        if !field.on.is_empty() {
            text.push_str(&format!(" for [{}]", codes(&field.on)));
        }
        if field.optional {
            text.push_str(" optional");
        }
        parts.push(text);
    }
    format!("{{{}}}", parts.join(", "))
}

fn codes(codes: &registry_platform_yaml::UniqueList<registry_platform_yaml::LocalId>) -> String {
    let mut names = codes.iter().take(8).map(|c| c.as_str()).collect::<Vec<_>>();
    if codes.len() > names.len() {
        names.push("see flow inspect for more");
    }
    names.join(", ")
}
