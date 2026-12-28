// SPDX-License-Identifier: Apache-2.0
//! Text output describes decisions and disclosures without dumping requests,
//! responses or the values of mapped constants to the terminal.
use registry_flow_core::Diagnostic;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

fn names(value: &Value) -> String {
    value
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys().map(String::as_str))
        .collect::<Vec<_>>()
        .join(", ")
}

fn items(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn label(value: &Value) -> &str {
    value.as_str().filter(|s| !s.is_empty()).unwrap_or("—")
}

pub(super) fn diagnostic(out: &mut impl Write, d: &Diagnostic) -> io::Result<()> {
    write!(out, "{}", d.render_human())?;
    // Only the decision proof supplies generated inputs and matching rule IDs.
    let Some(witness) = &d.counterexample else {
        return Ok(());
    };
    if let Some(steps) = &d.affected {
        writeln!(
            out,
            "  Affects {}",
            steps
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }
    let inputs = items(&witness["inputs"])
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>();
    if inputs.is_empty() {
        writeln!(out, "  All inputs omitted")?;
    } else {
        writeln!(out, "  Fails for {}", inputs.join(", "))?;
    }
    if let Some(rules) = witness["rules"].as_array().filter(|v| !v.is_empty()) {
        writeln!(
            out,
            "  Matches rules {}",
            rules.iter().map(label).collect::<Vec<_>>().join(", ")
        )?;
    }
    Ok(())
}

pub(super) fn inspect(out: &mut impl Write, body: &Value) -> io::Result<()> {
    for (process, plan) in items(&body["plan"]["processes"]) {
        writeln!(out, "Process {process}")?;
        if let Some(role) = plan["definition"]["asService"]["role"].as_str() {
            writeln!(out, "  Runs as {role}")?;
        }
        if let Some(roles) = plan["definition"]["callers"]["machine"]["roles"].as_array() {
            for role in roles {
                writeln!(out, "  Accepts requests from {}", label(role))?;
            }
        }
        for (step, detail) in items(&plan["steps"]) {
            let item = &body["objects"][format!("{process}.{step}")];
            writeln!(
                out,
                "  {step} · {} · {}",
                label(&detail["kind"]),
                label(&detail["label"])
            )?;
            if let Some(op) = detail["reference"].as_str().filter(|s| !s.is_empty()) {
                writeln!(out, "    Uses {op}")?;
            }
            if let Some(to) = item["recipient"].as_str() {
                writeln!(out, "    Sends to {to} for {}", label(&item["purpose"]))?;
            }
            for (key, value) in items(&detail["settings"]) {
                writeln!(out, "    {key} = {}", label(value))?;
            }
            if let Some(seconds) = item["deadlineSeconds"].as_u64() {
                writeln!(out, "    Deadline after {seconds} seconds")?;
            }
            if let Some(source) = item["initiator"].as_str() {
                writeln!(out, "    Excludes the verified initiator from {source}")?;
            }
            if let Some(evidence) = item["evidenceSources"].as_array() {
                for source in evidence {
                    writeln!(out, "    Requires evidence from {}", label(source))?;
                }
            }
            for (port, source) in items(&detail["inputs"]) {
                writeln!(
                    out,
                    "    {step}.{port} ← {}",
                    source["from"].as_str().unwrap_or("constant")
                )?;
            }
            for (name, route) in items(&item["exits"]) {
                let target = label(&route["target"]);
                if let Some(field) = route["condition"]["field"].as_str() {
                    writeln!(
                        out,
                        "    {field} = {} → {target}",
                        label(&route["condition"]["code"])
                    )?;
                } else if detail["default"].as_str() == Some(name) {
                    let cases = route["covers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(label)
                        .collect::<Vec<_>>()
                        .join(", ");
                    writeln!(out, "    Remaining codes ({cases}) → {target}")?;
                } else {
                    writeln!(out, "    → {target}")?;
                }
            }
        }
    }
    Ok(())
}

fn rules(decision: &Value) -> BTreeMap<&str, &Value> {
    decision["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|rule| (label(&rule["id"]), rule))
        .collect()
}

fn changes(out: &mut impl Write, name: &str, before: &Value, after: &Value) -> io::Result<()> {
    if before != after {
        writeln!(out, "  {name} · {} → {}", label(before), label(after))?;
    }
    Ok(())
}

pub(super) fn review(out: &mut impl Write, diff: &Value) -> io::Result<()> {
    writeln!(out, "Affected processes · {}", names(&diff["processes"]))?;
    for (id, decision) in items(&diff["decisions"]) {
        writeln!(out, "Decision {id}")?;
        let a = rules(&decision["before"]);
        let b = rules(&decision["after"]);
        for name in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            match (a.get(name), b.get(name)) {
                (Some(old), Some(new)) => {
                    changes(out, name, &old["result"], &new["result"])?;
                    for (field, test) in items(&new["tests"]) {
                        changes(out, &format!("{name}.{field}"), &old["tests"][field], test)?;
                    }
                }
                (Some(_), None) => writeln!(out, "  Removed rule {name}")?,
                (None, Some(_)) => writeln!(out, "  Added rule {name}")?,
                _ => {}
            }
        }
    }
    for (key, change) in items(&diff["changes"]) {
        let old = &change["before"];
        let new = &change["after"];
        if old.is_null() || new.is_null() {
            writeln!(
                out,
                "{} {key}",
                if old.is_null() { "Added" } else { "Removed" }
            )?;
            continue;
        }
        let fields = items(old)
            .chain(items(new))
            .filter_map(|(k, _)| (old[k] != new[k]).then_some(k))
            .collect::<BTreeSet<_>>();
        writeln!(
            out,
            "Changed {key} · {}",
            fields
                .into_iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )?;
        for name in ["recipient", "purpose", "reference", "initiator"] {
            changes(out, name, &old[name], &new[name])?;
        }
        for (k, v) in items(&new["settings"]) {
            changes(out, k, &old["settings"][k], v)?;
        }
        for (k, v) in items(&new["inputs"]) {
            changes(out, k, &old["inputs"][k]["from"], &v["from"])?;
        }
        if old["deadlineSeconds"] != new["deadlineSeconds"] {
            let deadline = |v: &Value| {
                v["deadlineSeconds"]
                    .as_u64()
                    .map(|s| format!("{s} seconds"))
                    .unwrap_or_else(|| "untimed".to_owned())
            };
            writeln!(out, "  Deadline · {} → {}", deadline(old), deadline(new))?;
        }
    }
    for (name, _) in items(&diff["expectations"]) {
        writeln!(out, "Expected results changed · {name}")?;
    }
    for (name, change) in items(&diff["examples"]) {
        let a = &change["before"];
        let b = &change["after"];
        writeln!(out, "Changed example {name} · simulated")?;
        changes(out, "Outcome", &a["end"], &b["end"])?;
        for (field, code) in items(&b["values"]) {
            if field
                .split_once('.')
                .is_some_and(|(step, _)| b["rule"].get(step).is_some())
            {
                changes(out, field, &a["values"][field], code)?;
            } else if a["values"][field] != *code {
                writeln!(out, "  Observed value changed")?;
            }
        }
    }
    Ok(())
}
