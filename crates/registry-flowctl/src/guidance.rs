// SPDX-License-Identifier: Apache-2.0
//! Presentation of authoring and simulation facts. The CLI has no input
//! eligibility, grant or route selection rules.
use super::{report_limits, Action, Diagnostic, Finding, Project};
use registry_flow_core::{authoring, Errors};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn operational(d: &Diagnostic) -> bool {
    matches!(
        d.code.as_str(),
        "flow.io.read" | "flow.io.target" | "flow.init.destination" | "flow.io.destination"
    )
}

pub(super) fn unavailable(path: &Path) -> bool {
    let manifest = if path.file_name().is_some_and(|s| s == "flow.yaml") {
        path.to_path_buf()
    } else {
        path.join("flow.yaml")
    };
    !manifest.is_file() || std::fs::File::open(manifest).is_err()
}

pub(super) fn read_error() -> Diagnostic {
    Finding::error(
        "flow.io.read",
        "",
        "The requested project could not be opened.",
        "Select a readable project directory containing flow.yaml.",
    )
    .into()
}

pub(super) fn inspect(action: &Action, root: &Path, body: &mut Value) -> Errors {
    let (point, scaffold) = match action {
        Action::Inspect { at, scaffold, .. } => (
            at.first()
                .zip(at.get(1))
                .map(|(p, s)| (p.as_str(), s.as_str())),
            scaffold.as_deref(),
        ),
        _ => (None, None),
    };
    let mut findings = Vec::new();
    if let Action::Check { target, .. } = action {
        body["target"] = json!({"status":"not-checked","findings":[],"liveChecks":[]});
        if let Some(file) = target {
            body["target"]["status"] = json!("unresolved");
            let finding = if !file.is_file() || std::fs::File::open(file).is_err() {
                Finding::error(
                    "flow.io.target",
                    "",
                    "The requested operator snapshot could not be opened.",
                    "Choose a readable snapshot outside the project.",
                )
            } else {
                Finding::error(
                    "flow.target.unresolved",
                    "",
                    "The requested snapshot could not establish static compatibility.",
                    "Check the snapshot version and obtain a fresh export from the operator.",
                )
            };
            findings.push(finding.into());
        }
    }
    let result = authoring::analyze(root, point, scaffold);
    if matches!(action, Action::Inspect { .. }) {
        body["authoring"] = json!(result.authoring);
    }
    findings.extend(result.findings);
    let p = match result.project {
        Ok(p) => p,
        Err(mut errors) => {
            if unavailable(root) {
                body["projectStatus"] = json!("unknown");
                errors.push(read_error());
            } else {
                body["projectStatus"] = json!("invalid");
            }
            body["simulated"] = json!(false);
            body["simulation"] = json!({"mode":"synthetic","discovered":null,"run":0,"passed":0,"failed":0,"skipped":null,"coverage":null,"results":{}});
            errors.extend(findings);
            return errors;
        }
    };
    body["projectStatus"] = json!("valid");
    let r = p.test();
    let mut results = json!({});
    let mut passed = 0;
    for file in p.examples.keys() {
        let errors: Vec<_> = r
            .diagnostics
            .iter()
            .filter(|d| d.file == *file || d.examples.contains(file))
            .map(|d| &d.code)
            .collect();
        let ok = errors.is_empty() && r.examples.contains_key(file);
        if ok {
            passed += 1
        }
        results[file] = json!({"mode":"synthetic","passed":ok,"diagnostics":errors});
        if let Some(end) = r
            .examples
            .get(file)
            .and_then(|e| e.end.as_deref())
            .filter(|_| ok)
        {
            results[file]["outcome"] = json!(end);
        }
    }
    let count = p.examples.len();
    body["simulated"] = json!(count > 0);
    body["simulation"] = json!({"mode":"synthetic","discovered":count,"run":count,"passed":passed,"failed":count-passed,"skipped":0,"results":results});
    if matches!(action, Action::Test { .. }) && count == 0 {
        findings.push(Finding::error("flow.test.empty","/examples","No examples were found.",
            format!("Add examples/received.json using the FlowExample {} schema. Supply the process, invented input and independent expected calls, route, end and output.",if p.plan.composition.is_some(){"v1alpha2 ordered events"}else{"v1alpha1 responses"})).into());
    }
    if matches!(action, Action::Test { trace: true, .. }) {
        if p.plan.composition.is_none() {
            findings.push(
                Finding::error(
                    "flow.trace.version",
                    "",
                    "Ordered step traces require v1alpha2 examples.",
                    "Run flow test without --trace for this project.",
                )
                .into(),
            );
        } else {
            body["trace"] = json!(r.trace);
        }
    }
    match p.digest() {
        Ok(digest) => body["digest"] = json!(digest),
        Err(errors) => findings.extend(errors),
    }
    body["plan"] = json!(p.plan);
    body["objects"] = json!(p.objects());
    report_limits(body);
    body["examples"] = json!(r.examples);
    for (name, progress) in body["examples"].as_object_mut().unwrap() {
        redact(progress);
        // Callable outputs can contain private inputs to a parent.
        if results[name]["passed"] != true
            || p.plan.callable(p.examples[name].process.as_str()).is_some()
        {
            progress["output"] = json!({});
        }
    }
    findings.extend(r.diagnostics);
    findings
}

fn redact(progress: &mut Value) {
    if !progress.is_object() {
        return;
    }
    progress["values"] = json!({});
    if let Some(calls) = progress["calls"].as_array_mut() {
        for c in calls {
            c["values"] = json!({});
            if let Some(m) = c.as_object_mut() {
                m.remove("initiator");
            }
        }
    }
}

pub(super) fn review(p: &Project, previous: Option<&Project>) -> Result<Value, Errors> {
    let mut details = if let Some(before) = previous {
        let mut details = json!(p.review(before));
        details["baselineDigest"] = json!(before.digest()?);
        for section in ["examples", "expectations"] {
            for change in details[section].as_object_mut().unwrap().values_mut() {
                for side in ["before", "after"] {
                    let value = &mut change[side];
                    redact(value);
                    if value.is_object() {
                        value["output"] = json!({});
                    }
                }
            }
        }
        details
    } else {
        json!({})
    };
    details["digest"] = json!(p.digest()?);
    details["summary"] = json!(p.plan.owner_summary(previous.map(|p| &p.plan)));
    Ok(details)
}

fn names(value: &Value) -> String {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn field_limits(field: &Value) -> String {
    let mut limits = Vec::new();
    if field["optional"] == true {
        limits.push("optional".to_owned());
    }
    if field["constant"] == true {
        limits.push("literal allowed".to_owned());
    }
    for (name, unit) in [
        ("maximumLength", "characters"),
        ("maximumUtf8Bytes", "UTF-8 bytes"),
        ("maximumItems", "items"),
    ] {
        if let Some(max) = field[name].as_u64() {
            limits.push(format!("maximum {max} {unit}"));
        }
    }
    for (name, label) in [("codes", "choices"), ("on", "only when")] {
        let list = names(&field[name]);
        if !list.is_empty() {
            limits.push(format!("{label} {list}"));
        }
    }
    if limits.is_empty() {
        String::new()
    } else {
        format!(" · {}", limits.join(" · "))
    }
}

fn show_scope(out: &mut impl Write, body: &Value, at: &Value) -> io::Result<()> {
    for (input, selection) in at["current"].as_object().into_iter().flatten() {
        if let Some(reference) = selection.as_str() {
            writeln!(out, "  Current {input} ← {reference}")?;
        }
    }
    for (input, references) in at["eligibleInputs"].as_object().into_iter().flatten() {
        let choices = names(references);
        if choices.is_empty() {
            writeln!(out, "  No verified source for {input}")?;
        } else {
            writeln!(out, "  Eligible for {input} · {choices}")?;
        }
    }
    if at["complete"] == false {
        writeln!(
            out,
            "  Suggestions are incomplete. {}",
            at["blocker"]
                .as_str()
                .unwrap_or("Check the preceding steps and the selected operation.")
        )?;
    }
    for (name, field) in at["unavailable"].as_object().into_iter().flatten() {
        let on = names(&field["on"]);
        if on.is_empty() {
            writeln!(out, "  Unavailable here · {name}")?;
        } else {
            writeln!(out, "  Unavailable here · {name} · only when {on}")?;
        }
    }
    if let (Some(process), Some(id)) = (at["process"].as_str(), at["id"].as_str()) {
        let step = &body["plan"]["processes"][process]["steps"][id];
        if let Some(reference) = step["reference"].as_str().filter(|reference| {
            let choices = &body["authoring"];
            ["starts", "activities"].iter().any(|group| {
                choices[*group]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| c["provider"].is_string() && c["reference"] == *reference)
            })
        }) {
            writeln!(out,"  From the project directory, run flow inspect . --at {process} {id} --scaffold {reference}")?;
        }
    }
    Ok(())
}

pub(super) fn render(out: &mut impl Write, body: &Value) -> io::Result<()> {
    if let Some(starter) = body.get("starter") {
        let endings = starter["ends"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "Created {}. Expected endings include {endings}. Run {}.",
            starter["template"].as_str().unwrap_or_default(),
            starter["next"].as_str().unwrap_or_default()
        )?;
    }
    if let Some(guide) = body.get("authoring") {
        if let Some(blocker) = guide["blocker"].as_str() {
            writeln!(out, "{blocker}")?;
        }
        for group in ["starts", "activities"] {
            for choice in guide[group].as_array().into_iter().flatten() {
                let text = |key: &str| choice[key].as_str().unwrap_or_default();
                writeln!(
                    out,
                    "{} · {} · {} · {}",
                    text("reference"),
                    text("kind"),
                    text("source"),
                    text("syntax")
                )?;
                if let Some(digest) = choice["digest"].as_str() {
                    writeln!(
                        out,
                        "  {} version {} · {digest}",
                        text("provider"),
                        text("version")
                    )?;
                }
                if let Some(op) = choice.get("operation") {
                    let recovery = &op["recovery"];
                    writeln!(
                        out,
                        "  Recipient and purpose · {} · {}",
                        op["recipient"].as_str().unwrap_or_default(),
                        op["purpose"].as_str().unwrap_or_default()
                    )?;
                    writeln!(out,"  Recovery by {} · up to {} attempt{} · {} s between attempts · {} s window",
                        recovery["method"].as_str().unwrap_or_default(),recovery["maximumAttempts"],
                        if recovery["maximumAttempts"]==1 {""} else {"s"},
                        recovery["retryDelaySeconds"],recovery["windowSeconds"])?;
                } else if choice["trigger"].is_null() {
                    writeln!(out, "  {}", text("description"))?;
                }
                for (port, shape) in [
                    ("trigger", "fields"),
                    ("operation", "inputs"),
                    ("operation", "outputs"),
                ] {
                    if let Some(fields) = choice[port][shape].as_object() {
                        for (id, field) in fields {
                            writeln!(
                                out,
                                "  {shape} · {id} · {} · {}{}",
                                field["type"].as_str().unwrap_or_default(),
                                field["basis"].as_str().unwrap_or_default(),
                                field_limits(field)
                            )?;
                        }
                    }
                }
            }
        }
        if let Some(at) = guide["at"].as_object() {
            writeln!(
                out,
                "{} / {} · {}",
                at["process"].as_str().unwrap_or_default(),
                at["id"].as_str().unwrap_or_default(),
                at["file"].as_str().unwrap_or_default()
            )?;
            show_scope(out, body, &guide["at"])?;
            if let Some(references) = at["references"].as_object() {
                for (name, field) in references {
                    writeln!(
                        out,
                        "  {name} · {} · {}",
                        field["type"].as_str().unwrap_or_default(),
                        field["basis"].as_str().unwrap_or_default()
                    )?;
                }
            }
        }
        for (process, points) in guide["processes"].as_object().into_iter().flatten() {
            for (node, edges) in points.as_object().into_iter().flatten() {
                let outgoing = edges
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(out, "  flow inspect . --at {process} {node} · {outgoing}")?;
            }
        }
        writeln!(out,"The local exports describe choices. Installation and live authority still need checking.")?;
    }
    if let Some(s) = body.get("simulation") {
        if s["discovered"].is_null() {
            writeln!(out, "Simulation not run.")?
        } else if s["run"] == 0 {
            writeln!(out, "0 examples run.")?
        } else {
            let end = s["results"]
                .as_object()
                .filter(|r| r.len() == 1)
                .and_then(|r| r.values().next())
                .and_then(|r| r["outcome"].as_str());
            if let Some(end) = end {
                writeln!(out, "1 passed · {end} · 0 external calls (simulation)")?
            } else {
                writeln!(
                    out,
                    "{} passed · {} failed · {} skipped · 0 external calls (simulation)",
                    s["passed"], s["failed"], s["skipped"]
                )?
            }
        }
    }
    Ok(())
}
