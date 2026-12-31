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

fn changed_keys<'a>(before: &'a Value, after: &'a Value) -> BTreeSet<&'a String> {
    items(before)
        .chain(items(after))
        .filter_map(|(key, _)| (before[key] != after[key]).then_some(key))
        .collect()
}

fn label(value: &Value) -> &str {
    value.as_str().filter(|s| !s.is_empty()).unwrap_or("—")
}

/// Who or what can start each flow, and whether anybody compared the roles.
pub(super) fn starts(out: &mut impl Write, body: &Value) -> io::Result<()> {
    for (_, sentence) in items(&body["starts"]) {
        writeln!(out, "{}", label(sentence))?;
    }
    if body["rolesCompared"] == false {
        writeln!(
            out,
            "The role names were not compared with service.yaml. Add --service FILE to compare them."
        )?;
    }
    Ok(())
}

/// A step may wait on a condition that names some of the codes only. This is
/// often meant, so it is said and never refused.
pub(super) fn open_codes(out: &mut impl Write, plan: &Value) -> io::Result<()> {
    for (process, body) in items(&plan["processes"]) {
        for (step, recheck) in items(&body["rechecks"]) {
            let codes = recheck["open"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let field = items(&recheck["exits"])
                .next()
                .map_or("a code", |(_, condition)| label(&condition["field"]));
            if !codes.is_empty() {
                writeln!(
                    out,
                    "{process}/{step} stays open when {field} is {}. Add a condition event for a value that shall end the wait.",
                    codes.join(" or ")
                )?;
            }
        }
    }
    Ok(())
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

pub(super) fn examples(
    out: &mut impl Write,
    body: &Value,
    diagnostics: &[Diagnostic],
) -> io::Result<()> {
    if let Some(results) = body["simulation"]["results"].as_array() {
        for entry in results {
            let file = entry["file"].as_str().unwrap_or_default();
            if let Some(end) = entry["end"].as_str() {
                writeln!(out, "{file} (simulated) → {end}")?;
            } else {
                let reason = entry["diagnostics"][0]
                    .as_u64()
                    .and_then(|i| diagnostics.get(i as usize))
                    .map(|d| d.message.as_str())
                    .unwrap_or("See the example diagnostics.");
                writeln!(out, "{file} (simulation failed) {reason}")?;
            }
            if let Some(lines) = body["trace"][file].as_array() {
                for line in lines.iter().filter_map(Value::as_str) {
                    writeln!(out, "  {line}")?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn summary(out: &mut impl Write, report: &Value) -> io::Result<()> {
    for (group, title) in [("services", "Service"), ("procedures", "Procedure")] {
        for (name, section) in items(&report[group]) {
            writeln!(out, "{title} {name}")?;
            for statement in section["statements"].as_array().into_iter().flatten() {
                writeln!(out, "  {}", label(statement))?;
            }
        }
    }
    if let Some(changes) = report["changes"].as_array() {
        if changes.is_empty() {
            writeln!(out, "No changes to the reviewed processes.")?;
        } else {
            writeln!(out, "Changes since the selected project")?;
            for change in changes {
                writeln!(out, "  {}", label(change))?;
            }
        }
    }
    Ok(())
}

fn offset(value: &Value) -> String {
    let Some(seconds) = value.as_i64() else {
        return "—".into();
    };
    let sign = if seconds < 0 { '-' } else { '+' };
    let n = seconds.unsigned_abs();
    let hm = format!("UTC{sign}{:02}:{:02}", n / 3600, n % 3600 / 60);
    match n % 60 {
        0 => hm,
        s => format!("{hm}:{s:02}"),
    }
}

fn calendar(out: &mut impl Write, body: &Value, process: &str) -> io::Result<()> {
    let composition = &body["plan"]["composition"];
    let Some(schedule) = composition["schedules"].get(process) else {
        return Ok(());
    };
    let days = schedule["weekdays"]
        .as_array()
        .into_iter()
        .flatten()
        .map(label)
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        out,
        "  Schedule {} · {days} at {} in {} · timezone rules {}",
        label(&schedule["id"]),
        label(&schedule["at"]),
        label(&schedule["timezone"]),
        label(&composition["scheduleRulesRevision"])
    )?;
    let Some(preview) = body["schedulePreviews"].get(process) else {
        return writeln!(out, "    Preview starts with --from 2027-01-01T00:00:00Z");
    };
    writeln!(
        out,
        "    Next 10 slots (offline). Live permission and open runs are unknown."
    )?;
    for slot in preview["slots"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "      {} local · {} ({}) · cutoff {} exclusive",
            label(&slot["localDate"]),
            label(&slot["instant"]),
            offset(&slot["utcOffsetSeconds"]),
            label(&slot["cutoff"])
        )?;
    }
    let Some(changes) = preview["transitions"].as_array().filter(|v| !v.is_empty()) else {
        return writeln!(out, "    No clock changes in the next 366 days.");
    };
    writeln!(out, "    Clock changes in the next 366 days")?;
    for change in changes {
        writeln!(
            out,
            "      {} · {} → {}",
            label(&change["instant"]),
            offset(&change["beforeOffsetSeconds"]),
            offset(&change["afterOffsetSeconds"])
        )?;
    }
    Ok(())
}

pub(super) fn inspect(out: &mut impl Write, body: &Value) -> io::Result<()> {
    for (process, plan) in items(&body["plan"]["processes"]) {
        writeln!(out, "Process {process}")?;
        calendar(out, body, process)?;
        let composition = &body["plan"]["composition"];
        if let Some(definition) = composition["definitions"][process].as_str() {
            writeln!(out, "  Checked definition {definition}")?;
            if let Some(import) = composition["imports"].get(process) {
                writeln!(
                    out,
                    "  Imported {} from {} at {}",
                    label(&import["process"]),
                    label(&import["file"]),
                    label(&import["digest"])
                )?;
            }
            if let Some(callable) = composition["interfaces"].get(process) {
                writeln!(
                    out,
                    "  Callable only. Inputs {}",
                    names(&callable["inputs"])
                )?;
                for (id, result) in items(&callable["returns"]) {
                    writeln!(out, "    Returns {id}")?;
                    for (key, projection) in items(&result["fields"]) {
                        writeln!(out, "      {key} ← {}", label(&projection["from"]))?;
                    }
                    for (key, private) in items(&result["sources"]) {
                        writeln!(
                            out,
                            "      Private source {key} from {}",
                            label(&private["step"])
                        )?;
                    }
                }
            }
            let bounds = &composition["bounds"][process];
            writeln!(
                out,
                "  Per run · maximum requests {} · attempts {} · depth {} · steps {} · waits {}",
                bounds["requests"],
                bounds["attempts"],
                bounds["depth"],
                bounds["steps"],
                bounds["waits"]
            )?;
            if let Some(days) = composition["deadlinesDays"][process].as_u64() {
                writeln!(out, "  Deadline after {days} days")?;
            }
            for alias in composition["products"][process]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                writeln!(
                    out,
                    "  Requires {alias} at {}",
                    label(&body["plan"]["contracts"][alias]["provider"])
                )?;
            }
        }
        if let Some(role) = plan["definition"]["asService"]["role"].as_str() {
            writeln!(out, "  Runs as {role}")?;
        }
        writeln!(out, "  {}", label(&body["starts"][process]))?;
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
            if let Some(wait) = detail.get("wait") {
                if let Some(seconds) = wait["waitForSeconds"].as_u64() {
                    writeln!(out, "    Waits for {seconds} seconds")?;
                } else if let Some(field) = wait["field"].as_str() {
                    writeln!(out, "    Waits until the confirmed time in {field}")?;
                } else if let Some(instant) = wait["instant"].as_str() {
                    writeln!(out, "    Waits until {instant}")?;
                }
            }
            for (role, source) in items(&detail["sourceNames"]) {
                writeln!(
                    out,
                    "    Requires {role} from {}.{}",
                    label(&detail["sources"][role]),
                    label(source)
                )?;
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
            for (port, choices) in items(&item["eligibleInputs"]) {
                let sources = identifiers(choices);
                writeln!(out, "    Eligible sources for {step}.{port} · {sources}")?;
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
    for (id, object) in items(&body["objects"]) {
        let consumers = identifiers(&object["usedBy"]);
        if !consumers.is_empty() {
            writeln!(out, "{id} used by {consumers}")?;
        }
    }
    Ok(())
}

fn identifiers(list: &Value) -> String {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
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
    if before == after {
        return Ok(());
    }
    match (before.as_str(), after.as_str()) {
        (None, Some(value)) => writeln!(out, "  Added {name} · {value}"),
        (Some(value), None) => writeln!(out, "  Removed {name} · {value}"),
        (Some(old), Some(new)) => writeln!(out, "  {name} · {old} → {new}"),
        _ => Ok(()),
    }
}

// Input declarations on processes and decisions are types, not mappings.
fn mapping(value: &Value) -> Value {
    if value["value"].is_string() {
        Value::from("constant")
    } else {
        value["from"].clone()
    }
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
                    for field in changed_keys(&old["tests"], &new["tests"]) {
                        changes(
                            out,
                            &format!("{name}.{field}"),
                            &old["tests"][field],
                            &new["tests"][field],
                        )?;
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
        let fields = changed_keys(old, new);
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
        for k in changed_keys(&old["settings"], &new["settings"]) {
            changes(out, k, &old["settings"][k], &new["settings"][k])?;
        }
        for k in changed_keys(&old["inputs"], &new["inputs"]) {
            let before = &old["inputs"][k];
            let after = &new["inputs"][k];
            if before["value"].is_string() && after["value"].is_string() {
                writeln!(out, "  {k} · constant changed")?;
            } else {
                changes(out, k, &mapping(before), &mapping(after))?;
            }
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
        for field in changed_keys(&a["values"], &b["values"]) {
            // A step can change kind. Only print codes for values produced by
            // a decision on their own side of the comparison.
            let decision = |trace: &Value| {
                trace["values"].get(field).is_none()
                    || field
                        .split_once('.')
                        .is_some_and(|(step, _)| trace["rule"].get(step).is_some())
            };
            if decision(a) && decision(b) {
                changes(out, field, &a["values"][field], &b["values"][field])?;
            } else {
                let status = if a["values"].get(field).is_none() {
                    "Added observed value"
                } else if b["values"].get(field).is_none() {
                    "Removed observed value"
                } else {
                    "Observed value changed"
                };
                writeln!(out, "  {status} · {field}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn multiple_mismatches_count_as_one_failed_example() {
        let report = json!({"simulation": {"results": [
            {"file":"a.json","end":"received"},
            {"file":"b.json","diagnostics":[0,1]}
        ]}});
        let mut mismatch = Diagnostic::from(registry_platform_yaml::Diagnostic::error(
            "flow.example.mismatch",
            "",
            "Wrong result.",
            "Check the example.",
        ));
        mismatch.examples.push("b.json".into());
        let mut out = Vec::new();
        examples(&mut out, &report, &[mismatch.clone(), mismatch]).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text.matches("a.json (simulated) → received").count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches("b.json (simulation failed)").count(),
            1,
            "{text}"
        );
    }

    #[test]
    fn review_compares_both_sides_without_exposing_constants_or_observations() {
        let diff = json!({
            "decisions":{"rate":{
                "before":{"rules":[{"id":"standard","tests":{"level":"3"}}]},
                "after":{"rules":[{"id":"standard","tests":{"group":"regular"}}]}
            }},
            "changes":{"service.call":{
                "before":{"settings":{"policy":"first"},"inputs":{
                    "changed":{"value":"private-one"},"removed":{"from":"read.id"},
                    "source":{"from":"read.name"},"fixed":{"value":"private-two"}
                }},
                "after":{"settings":{"action":"send"},"inputs":{
                    "changed":{"value":"private-three"},"added":{"value":"private-four"},
                    "source":{"value":"private-five"},"fixed":{"from":"read.code"}
                }}
            }},
            "examples":{"sample":{
                "before":{"values":{"fee.band":"lower","read.id":"private-six","other.x":"private-seven"},"rule":{"fee":"low"}},
                "after":{"values":{"other.x":"higher"},"rule":{"other":"standard"}}
            }}
        });
        let mut out = Vec::new();
        review(&mut out, &diff).unwrap();
        let text = String::from_utf8(out).unwrap();
        for detail in [
            "Removed standard.level · 3",
            "Added standard.group · regular",
            "Removed policy · first",
            "Added action · send",
            "changed · constant changed",
            "Removed removed · read.id",
            "Added added · constant",
            "source · read.name → constant",
            "fixed · constant → read.code",
            "Removed fee.band · lower",
            "Removed observed value · read.id",
            "Observed value changed · other.x",
        ] {
            assert!(text.contains(detail), "missing {detail} in {text}");
        }
        assert!(!text.contains("private-"), "{text}");
    }
}
