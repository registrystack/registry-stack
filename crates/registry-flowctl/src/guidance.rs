// SPDX-License-Identifier: Apache-2.0
//! Presentation of authoring and simulation facts. The CLI has no input
//! eligibility, grant or route selection rules.
mod service;
mod target;
mod templates;

use super::{Action, Diagnostic, Finding, Project};
use registry_flow_core::{
    authoring,
    simulation::{empty_diagnostic, Simulation, Status},
    Errors,
};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn operational(d: &Diagnostic) -> bool {
    matches!(
        d.code.as_str(),
        "flow.io.read"
            | "flow.io.service"
            | "flow.io.target"
            | "flow.io.templates"
            | "flow.init.destination"
            | "flow.io.destination"
    )
}

// A requested comparison never falls back to a first version. Read both
// inputs with the native loader so a missing baseline cannot mask a source
// error or turn into an ordinary validation refusal.
pub(super) fn comparison(
    project: &Path,
    against: Option<&Path>,
    body: &mut Value,
) -> Result<(Project, Option<Project>), Errors> {
    let checked = registry_flow_core::load(project);
    body["projectStatus"] = json!(match &checked {
        Ok(_) => "valid",
        Err(errors) if errors.iter().any(operational) => "unknown",
        Err(_validation_findings) => "invalid",
    });
    let baseline = against.map(registry_flow_core::load).transpose();
    match (checked, baseline) {
        (Ok(current), Ok(prior)) => Ok((current, prior)),
        (current, Err(mut issues)) => {
            let mut errors = current.err().unwrap_or_default();
            for issue in &mut issues {
                issue.finding.message = format!("Requested baseline. {}", issue.finding.message);
            }
            errors.extend(issues);
            Err(errors)
        }
        (Err(errors), Ok(_)) => Err(errors),
    }
}

// Chrono's FromStr also accepts variable-width dates, spaces, UTC and
// compact offsets. Restrict spelling here and let it resolve the instant.
fn rfc3339_shape(from: &str) -> bool {
    let local = match from.as_bytes() {
        [local @ .., b'Z' | b'z'] | [local @ .., b'+' | b'-', _, _, b':', _, _] => local,
        _ => return false,
    };
    matches!(local,
        [_, _, _, _, b'-', _, _, b'-', _, _, b'T' | b't', _, _, b':', _, _, b':', _, _, fraction @ ..]
        if fraction.is_empty() || matches!(fraction, [b'.', _, ..])
    ) && from.bytes().all(|b| b.is_ascii_graphic())
}

fn calendars(p: &Project, from: &str) -> Result<Value, Diagnostic> {
    let start = from.parse().ok().filter(|_| rfc3339_shape(from)).ok_or_else(|| {
        Diagnostic::from(Finding::error(
            "flow.schedule.from",
            "/from",
            "The --from value must be an RFC3339 instant with a UTC offset.",
            "Supply a date and time such as --from 2027-01-01T00:00:00Z or --from 2027-01-01T08:00:00+08:00.",
        ))
    })?;
    let mut previews = serde_json::Map::new();
    if let Some(composition) = &p.plan.composition {
        for (process, schedule) in &composition.schedules {
            previews.insert(process.clone(), json!(schedule.preview(start)?));
        }
    }
    if previews.is_empty() {
        return Err(Finding::error(
            "flow.schedule.none",
            "/from",
            "There are no checked schedules to preview in this project.",
            "Omit --from or inspect a v1alpha2 project with a scheduled service.",
        )
        .into());
    }
    Ok(Value::Object(previews))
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
    let result = authoring::analyze(root, point, scaffold);
    if matches!(action, Action::Inspect { .. }) {
        body["authoring"] = json!(result.authoring);
    }
    let mut findings = result.findings;
    if let Action::Check {
        target,
        template_contracts,
        service,
        ..
    } = action
    {
        let plan = result.project.as_ref().ok().map(|p| &p.plan);
        findings.extend(service::check(plan, service.as_deref(), root, body));
        findings.extend(target::check(plan, target.as_deref(), body));
        findings.extend(templates::check(plan, template_contracts, body));
        findings.extend(result.warnings);
    }
    let p = match result.project {
        Ok(p) => p,
        Err(mut errors) => {
            if errors.iter().any(operational) {
                body["projectStatus"] = json!("unknown");
            } else {
                body["projectStatus"] = json!("invalid");
            }
            body["simulated"] = json!(false);
            body["simulation"] = json!(Simulation::unknown());
            errors.extend(findings);
            return errors;
        }
    };
    body["projectStatus"] = json!("valid");
    let starts = p.plan.processes.keys();
    body["starts"] = starts
        .map(|id| (id.clone(), json!(p.plan.start_sentence(id))))
        .collect();
    if let Action::Inspect {
        from: Some(from), ..
    } = action
    {
        match calendars(&p, from) {
            Ok(previews) => body["schedulePreviews"] = previews,
            Err(error) => findings.push(error),
        }
    }
    let r = p.test();
    let mut simulation = Simulation::capture(&p, &r);
    if let Some(d) = empty_diagnostic(&p) {
        if matches!(action, Action::Inspect { .. }) {
            simulation.guide = Some(d.suggested_action.clone());
        }
        if matches!(action, Action::Test { .. }) {
            findings.push(d);
        }
    }
    body["simulated"] = json!(simulation.run > 0);
    body["simulation"] = json!(simulation);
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
    body["examples"] = json!(r.examples);
    for entry in &simulation.results {
        if let Some(progress) = body["examples"].get_mut(&entry.file) {
            redact(progress);
            // Callable outputs can contain private inputs to a parent.
            if entry.status != Status::Passed || p.plan.callable(&entry.process).is_some() {
                progress["output"] = json!({});
            }
        }
    }
    // The per-file diagnostic references are indices into this list.
    let mut errors = r.diagnostics;
    errors.extend(findings);
    errors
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
    for (key, label) in [
        ("minimum", "minimum"),
        ("maximum", "maximum"),
        ("scale", "decimal places"),
    ] {
        if let Some(bound) = field[key].as_i64() {
            limits.push(format!("{label} {bound}"));
        }
    }
    if let Some(bound) = field["minimumLength"].as_u64() {
        limits.push(format!("minimum {bound} characters"));
    }
    for (flag, label) in [
        ("publish", "publishable"),
        ("allowEmpty", "empty allowed"),
        (
            "nonblankWithoutControls",
            "nonblank without control characters",
        ),
    ] {
        if field[flag] == true {
            limits.push(label.to_owned());
        }
    }
    for (name, unit) in [
        ("maximumBytes", "bytes"),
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

// Render only the export's logical references. Sibling obligations with
// the same group must refer to the same occurrence, not merely equal data.
fn origin(out: &mut impl Write, input: &str, rule: &Value) -> io::Result<()> {
    let name = |k: &str| rule[k].as_str().unwrap_or_default();
    let producer = if rule["start"] == true {
        "start".into()
    } else if let Some(decision) = rule["decision"].as_str() {
        decision.to_owned()
    } else {
        format!("{}.{}", name("provider"), name("operation"))
    };
    write!(
        out,
        "    {input} ← {producer}.{} · same occurrence · {}",
        name("field"),
        name("group")
    )?;
    if let Some(trigger) = rule.get("trigger") {
        let start = trigger
            .get("event")
            .or_else(|| trigger.get("request"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        write!(
            out,
            " · {}.{start} version {}",
            trigger["provider"].as_str().unwrap_or_default(),
            trigger["version"].as_str().unwrap_or_default()
        )?;
    }
    for key in ["basis", "code"] {
        if let Some(value) = rule[key].as_str() {
            write!(out, " · {key} {value}")?;
        }
    }
    // A group of settings is one choice. Do not mix the fields of two choices.
    for (n, tuple) in std::iter::once(&rule["settings"])
        .chain(rule["alternativeSettings"].as_array().into_iter().flatten())
        .enumerate()
    {
        let fields = tuple
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|value| format!("{k}={value}")))
            .collect::<Vec<_>>();
        if !fields.is_empty() {
            write!(
                out,
                "{}{}",
                if n == 0 { " · " } else { " or " },
                fields.join(", ")
            )?;
        }
    }
    writeln!(out)?;
    for (port, source) in rule["inputs"].as_object().into_iter().flatten() {
        origin(out, &format!("{input}.{port}"), source)?;
    }
    Ok(())
}

fn show_requirements(out: &mut impl Write, op: &Value) -> io::Result<()> {
    for (input, source) in op["origins"].as_object().into_iter().flatten() {
        origin(out, input, source)?;
    }
    if let Some(initiator) = op.get("initiator") {
        origin(out, "Initiator", initiator)?;
    }
    for private in op["requires"].as_array().into_iter().flatten() {
        origin(out, "Private prerequisite", private)?;
    }
    if op["enforcesExpiry"] == true {
        let required = if op["deadlineRequired"] == true {
            "required"
        } else {
            "optional"
        };
        write!(
            out,
            "  The owner must confirm expiry. A timer is {required}."
        )?;
        if let Some(permitted) = op.get("permittedDeadlineSeconds") {
            write!(out, " Permitted seconds {permitted}")?;
        }
        writeln!(out)?;
    }
    Ok(())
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
        let p = &body["plan"]["processes"][process];
        let step = &p["steps"][id];
        let start = p["start"] == id;
        let group = if start { "starts" } else { "activities" };
        let offers = body["authoring"][group]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| {
                c["provider"].is_string()
                    && (start || at["edge"] == true || step["reference"] == c["reference"])
            })
            .filter_map(|c| c["reference"].as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if !offers.is_empty() {
            writeln!(out, "Preview a selection from the project directory.")?;
            for reference in offers {
                writeln!(
                    out,
                    "  flow inspect . --at {process} {id} --scaffold {reference}"
                )?;
            }
        }
    }
    Ok(())
}

fn show_draft(out: &mut impl Write, d: &Value) -> io::Result<()> {
    let get = |key: &str| d[key].as_str().unwrap_or_default();
    let state = if d["complete"] == true {
        "Checked draft"
    } else {
        "Partial draft"
    };
    writeln!(
        out,
        "{state} · {} · {} · {}",
        get("reference"),
        get("kind"),
        d["settings"]
    )?;
    for (field, label) in [("previous", "Existing"), ("impact", "Proposed")] {
        if let Some(effect) = d.get(field) {
            writeln!(
                out,
                "  {label} · {} · {} · effects {} · fields {}",
                effect["recipient"].as_str().unwrap_or_default(),
                effect["purpose"].as_str().unwrap_or_default(),
                names(&effect["effects"]),
                names(&effect["disclosures"])
            )?;
        }
    }
    for (key, label) in [
        ("roles", "Private evidence roles"),
        ("machineRoles", "Machine roles"),
    ] {
        if d.get(key).is_some() {
            writeln!(out, "  {label} · {}", names(&d[key]))?;
        }
    }
    for (group, label) in [
        ("inputs", "Required input"),
        ("inputs", "Optional input"),
        ("outputs", "Output"),
    ] {
        for field in d[group].as_array().into_iter().flatten() {
            if group == "inputs" && (field["optional"] == true) != (label == "Optional input") {
                continue;
            }
            write!(
                out,
                "  {label} · {} · {}",
                field["name"].as_str().unwrap_or_default(),
                field["type"].as_str().unwrap_or_default()
            )?;
            if let Some(source) = field["from"].as_str() {
                write!(out, " ← {source}")?;
            }
            for (key, prefix) in [
                ("on", "only on"),
                ("choices", "checked choices"),
                ("potential", "potential, unchecked"),
            ] {
                if field.get(key).is_some() {
                    write!(out, " · {prefix} {}", names(&field[key]))?;
                }
            }
            writeln!(out)?;
        }
    }
    for route in d["routes"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "  {} · {}{} → {}",
            route["code"].as_str().unwrap_or_default(),
            route["sequenceFlow"].as_str().unwrap_or("choose edge"),
            if route["default"] == true {
                " (default)"
            } else {
                ""
            },
            route["target"].as_str().unwrap_or("choose destination")
        )?;
    }
    for key in ["fragments", "companionEdits"] {
        for part in d[key].as_array().into_iter().flatten() {
            writeln!(
                out,
                "  {} · {}
{}",
                part["file"].as_str().unwrap_or_default(),
                part["insertionPoint"].as_str().unwrap_or_default(),
                part["text"].as_str().unwrap_or_default()
            )?;
        }
    }
    if let Some(reason) = d.get("blocker") {
        writeln!(
            out,
            "  {} · {} {}",
            reason["code"].as_str().unwrap_or_default(),
            reason["message"].as_str().unwrap_or_default(),
            reason["suggestedAction"].as_str().unwrap_or_default()
        )?;
    }
    for question in d["questions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        writeln!(out, "  {question}")?;
    }
    if let Some(diff) = d["diff"].as_str() {
        writeln!(
            out,
            "Review this edit against the inspected files. Regenerate it after any change.\n{diff}"
        )?;
    }
    Ok(())
}

pub(super) fn render(out: &mut impl Write, body: &Value) -> io::Result<()> {
    if let Some(comparison) = body.get("target") {
        if let Some(status) = body["projectStatus"].as_str() {
            writeln!(out, "Project status · {status}")?;
        }
        target::render(out, comparison)?;
    }
    if let Some(coverage) = body.get("templateContracts") {
        templates::render(out, coverage)?;
    }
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
            "Created {}. Check {} for the expected endings ({endings}). Run {}.",
            starter["template"].as_str().unwrap_or_default(),
            names(&starter["examples"]),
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
                    show_requirements(out, op)?;
                } else {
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
        for draft in guide["drafts"].as_array().into_iter().flatten() {
            show_draft(out, draft)?;
        }
        for (process, points) in guide["processes"].as_object().into_iter().flatten() {
            for (node, edges) in points.as_object().into_iter().flatten() {
                writeln!(out, "  flow inspect . --at {process} {node}")?;
                for edge in edges
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    writeln!(out, "    flow inspect . --at {process} {edge}")?;
                }
            }
        }
        writeln!(out,"The local exports describe choices. Installation and live authority still need checking.")?;
    }
    if let Some(s) = body.get("simulation") {
        if s["discovered"].is_null() {
            writeln!(out, "Simulation not run.")?
        } else if s["run"] == 0 {
            writeln!(out, "0 examples run.")?;
            if let Some(guide) = s["guide"].as_str() {
                writeln!(out, "{guide}")?;
            }
        } else {
            let end = s["results"]
                .as_array()
                .filter(|r| r.len() == 1)
                .and_then(|r| r[0]["end"].as_str());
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
        if let Some(untested) = s["coverage"]["untested"].as_array() {
            for key in untested {
                write!(
                    out,
                    "Untested {}/{}",
                    key["process"].as_str().unwrap_or_default(),
                    key["node"].as_str().unwrap_or_default()
                )?;
                for part in ["edge", "code"] {
                    if let Some(name) = key[part].as_str() {
                        write!(out, " {part} {name}")?;
                    }
                }
                writeln!(out)?;
            }
        }
    }
    Ok(())
}
