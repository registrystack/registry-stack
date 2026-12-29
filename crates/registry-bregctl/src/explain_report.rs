// SPDX-License-Identifier: Apache-2.0
//! Human summaries of the same compiled documents returned by JSON explain.
use serde_json::Value;

use crate::report::Lines;

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn names(value: &Value, key: &str) -> String {
    let names = items(value)
        .filter_map(|item| item.as_str().or_else(|| item[key].as_str()))
        .collect::<Vec<_>>();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

pub(crate) fn mutation_policy(value: &Value, depth: usize, lines: &mut Lines) {
    if let Some(policy) = value.as_object().filter(|policy| !policy.is_empty()) {
        let requirements = policy
            .iter()
            .map(|(operation, mode)| format!("{operation}: {}", text(mode)))
            .collect::<Vec<_>>()
            .join(", ");
        lines.pairs_at(depth, &[("change control", requirements)]);
    }
}

pub(crate) fn render(value: &Value, lines: &mut Lines) -> bool {
    match text(&value["kind"]) {
        "BRegModelExplanation" => model(value, lines),
        "BRegActionsExplanation" | "BRegProposalsExplanation" => actions(&value["actions"], lines),
        "BRegRoutesExplanation" => routes(value, lines),
        "BRegQueriesExplanation" => queries(value, lines),
        "BRegEventsExplanation" => events(value, lines),
        "BRegLifecycleExplanation" => lifecycle(value, lines),
        _ => return false,
    }
    lines.blank();
    lines.prose(1, "Use --format json for the complete compiled definition.");
    true
}

fn field_rules(id: &str, value: &Value, keys: &[(&str, bool)], depth: usize, lines: &mut Lines) {
    for &(key, is_required) in keys {
        let Some(raw) = value.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let description =
            match serde_json::from_value::<registry_platform_predicate::PredicateExpr>(raw.clone())
            {
                Ok(expr) if is_required => {
                    registry_platform_predicate::explain_required_when(id, &expr)
                }
                Ok(expr) => registry_platform_predicate::explain_allowed_when(id, &expr),
                Err(_) => format!("{id} {key}: {raw}"),
            };
        lines.listed(depth, &description);
    }
}

/// The whole numbers that every field filled from one input accepts.
fn stored_range(range: &Value) -> Option<String> {
    match (range["minimum"].as_i64(), range["maximum"].as_i64()) {
        (Some(minimum), Some(maximum)) => Some(format!("from {minimum} to {maximum}")),
        (Some(minimum), None) => Some(format!("{minimum} or more")),
        (None, Some(maximum)) => Some(format!("{maximum} or less")),
        (None, None) => None,
    }
}

/// The Record rules a form of this Action cannot follow, each with the reason.
fn uncarried_rules(rules: &Value, lines: &mut Lines) {
    if items(rules).next().is_none() {
        return;
    }
    lines.listed(
        2,
        "record rules a form cannot follow, checked when the change is saved:",
    );
    for rule in items(rules) {
        let key = if rule["kind"] == "required-when" {
            ("requiredWhen", true)
        } else {
            ("allowedWhen", false)
        };
        let field = format!("{}.{}", text(&rule["recordType"]), text(&rule["field"]));
        field_rules(
            &field,
            &serde_json::json!({ key.0: rule["when"] }),
            &[key],
            3,
            lines,
        );
        let reason = match text(&rule["reason"]) {
            "scripted-plan" => "a script decides what is written",
            "controlling-field-not-an-input" => "no input sets every field the rule reads",
            "governed-field-not-an-input" => "no input sets this field",
            "stored-value-kept" => "an input left out keeps the stored value",
            "input-fills-several-fields" => "one input fills several fields",
            other => other,
        };
        lines.listed(4, reason);
    }
}

fn attachment_slot(id: &str, slot: &Value, lines: &mut Lines) {
    let types = names(&slot["documentTypes"], "id");
    lines.listed(
        2,
        &format!(
            "attachment {id}: {}, {}{}",
            text(&slot["classification"]),
            if slot["required"] == true {
                "required"
            } else {
                "optional"
            },
            if items(&slot["documentTypes"]).next().is_some() {
                format!(", one of {types}")
            } else {
                String::new()
            }
        ),
    );
    field_rules(
        id,
        slot,
        &[("requiredWhen", true), ("allowedWhen", false)],
        3,
        lines,
    );
}

fn model(value: &Value, lines: &mut Lines) {
    lines.heading(&format!("Registry {}:", text(&value["registryId"])));
    for record in items(&value["recordTypes"]) {
        lines.blank();
        lines.item(&format!("record type {}", text(&record["id"])));
        lines.pairs_at(
            2,
            &[
                ("API name", text(&record["apiName"]).into()),
                ("mutation mode", text(&record["mutationMode"]).into()),
                ("classification", text(&record["classification"]).into()),
            ],
        );
        mutation_policy(&record["mutationPolicy"], 2, lines);
        for field in items(&record["fields"]) {
            lines.listed(
                2,
                &format!(
                    "{}: {}, {}",
                    text(&field["id"]),
                    text(&field["classification"]),
                    if field["required"] == true {
                        "required"
                    } else {
                        "optional"
                    }
                ),
            );
            field_rules(
                text(&field["id"]),
                field,
                &[("requiredWhen", true), ("allowedWhen", false)],
                3,
                lines,
            );
        }
        for (id, relation) in record["relationships"].as_object().into_iter().flatten() {
            lines.listed(
                2,
                &format!(
                    "relationship {id}: {} -> {}",
                    text(&relation["sourceRecordType"]),
                    text(&relation["targetRecordType"])
                ),
            );
        }
    }
    lines.pairs(&[
        ("actions", names(&value["actions"], "id")),
        (
            "statistical datasets",
            names(&value["statisticalDatasets"], "id"),
        ),
    ]);
}

pub(crate) fn actions(value: &Value, lines: &mut Lines) {
    lines.heading("Actions:");
    if items(value).next().is_none() {
        lines.bullet("No Actions declared.");
    }
    for action in items(value) {
        lines.blank();
        lines.item(&format!(
            "{} ({})",
            text(&action["id"]),
            text(&action["execution"]["mode"])
        ));
        lines.pairs_at(2, &[("inputs", names(&action["inputs"], "id"))]);
        for input in items(&action["inputs"]) {
            field_rules(
                text(&input["id"]),
                input,
                &[
                    ("requiredWhen", true),
                    ("allowedWhen", false),
                    ("derivedRequiredWhen", true),
                    ("derivedAllowedWhen", false),
                ],
                3,
                lines,
            );
            if let Some(range) = stored_range(&input["storedRange"]) {
                lines.listed(3, &format!("{} must be {range}", text(&input["id"])));
            }
        }
        for (id, slot) in action["execution"]["proposal"]["attachments"]
            .as_object()
            .into_iter()
            .flatten()
        {
            attachment_slot(id, slot, lines);
        }
        uncarried_rules(&action["uncarriedRules"], lines);
        let plan = &action["plan"];
        if plan["type"] == "scripted" {
            let action_plan = &plan["actionPlan"];
            let script = format!("Rhai script ({})", text(&action_plan["source"]));
            lines.pairs_at(2, &[("Action logic", script)]);
            if let Some(module) = action_plan["sourceModule"].as_str() {
                lines.pairs_at(2, &[("source module", module.into())]);
            }
            for write in items(&action_plan["writes"]) {
                lines.listed(
                    2,
                    &format!(
                        "write ceiling: {} {}, fields {}",
                        text(&write["operation"]),
                        text(&write["targetRecordType"]),
                        names(&write["fields"], "id")
                    ),
                );
            }
        } else {
            lines.pairs_at(2, &[("Action logic", "fixed changes".into())]);
            for effect in items(&plan["effects"]) {
                lines.listed(
                    2,
                    &format!(
                        "effect {}: {} {}, fields {}",
                        text(&effect["id"]),
                        text(&effect["operation"]),
                        text(&effect["target"]["recordType"]),
                        names(&effect["mutations"], "field")
                    ),
                );
            }
        }
        for guard in items(&action["commitGuards"]) {
            let description = if guard["revisionUnchanged"] == true {
                "revision unchanged".to_owned()
            } else if let Some(when) = guard.get("when") {
                match serde_json::from_value::<registry_platform_predicate::PredicateExpr>(
                    when.clone(),
                ) {
                    Ok(expr) => registry_platform_predicate::explain_predicate(&expr),
                    Err(_) => when.to_string(),
                }
            } else {
                "unspecified".to_owned()
            };
            lines.listed(
                2,
                &format!("commit guard {}: {description}", text(&guard["input"])),
            );
        }
        action_permissions(&action["permissions"], 2, lines);
        let stages = availability_stages(action)
            .into_iter()
            .map(|(stage, mode)| format!("{stage} ({mode})"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.pairs_at(2, &[("availability stages", stages)]);
        if action["execution"]["mode"] == "proposal" {
            let proposal = &action["execution"]["proposal"];
            let review = &proposal["review"];
            let review_description = if review["type"] == "none" {
                "none".into()
            } else {
                format!(
                    "{}; policy {}{}",
                    text(&review["authority"]),
                    text(&review["policy"]["id"]),
                    if review["policy"]["version"].is_string() {
                        " (exact pin)"
                    } else {
                        " (selected at acceptance)"
                    }
                )
            };
            lines.pairs_at(
                2,
                &[
                    ("review", review_description),
                    ("application", text(&proposal["application"]["mode"]).into()),
                ],
            );
            if proposal
                .get("systemApplyGrant")
                .is_some_and(Value::is_object)
            {
                lines.prose(
                    2,
                    "Restricted built-in executor holds the compiled system apply grant.",
                );
                system_apply_grant(&proposal["systemApplyGrant"], 2, lines);
            }
            let submit_guards = &proposal["submitGuards"];
            for guard in items(&submit_guards["identity"]) {
                lines.listed(
                    2,
                    &format!(
                        "Submit guard {}: {}",
                        text(&guard["id"]),
                        text(&guard["label"])
                    ),
                );
            }
            proposal_permissions(
                &proposal["permissions"],
                &action["inputs"],
                submit_guards.is_object(),
                2,
                lines,
            );
        }
    }
}

fn availability_stages(action: &Value) -> Vec<(&'static str, &'static str)> {
    let mut stages = vec![("authority", "dry-run")];
    if items(&action["commitGuards"]).next().is_some() {
        stages.push(("guards", "dry-run"));
    }
    let has_input_rules = items(&action["inputs"]).any(|input| {
        [
            "requiredWhen",
            "allowedWhen",
            "derivedRequiredWhen",
            "derivedAllowedWhen",
        ]
        .into_iter()
        .any(|key| input.get(key).is_some_and(|v| !v.is_null()))
    });
    if has_input_rules {
        stages.push(("input-rules", "dry-run"));
    }
    let plan = &action["plan"];
    let is_scripted = plan["type"] == "scripted";
    let has_effects = if is_scripted {
        items(&plan["actionPlan"]["writes"]).next().is_some()
    } else {
        items(&plan["effects"]).next().is_some()
    };
    if is_scripted {
        stages.push(("plan", "dry-run"));
    }
    if has_effects {
        stages.push(("record-rules", "dry-run"));
        stages.push(("write-boundary", "dry-run"));
        stages.push(("uniqueness", "dry-run"));
    }
    let has_create = if is_scripted {
        items(&plan["actionPlan"]["writes"]).any(|write| text(&write["operation"]) == "create")
    } else {
        items(&plan["effects"]).any(|effect| text(&effect["operation"]) == "create")
    };
    if has_create {
        stages.push(("identifiers", "dry-run"));
    }
    let has_attachments = action["attachments"]
        .as_object()
        .is_some_and(|attachments| !attachments.is_empty())
        || action["execution"]["proposal"]["attachments"]
            .as_object()
            .is_some_and(|attachments| !attachments.is_empty());
    if has_attachments {
        stages.push(("attachments", "dry-run"));
    }
    if items(&action["dependencies"]["evidence"]).next().is_some() {
        stages.push(("evidence", "external-call"));
    }
    stages
}

pub(crate) fn json_list_or(value: &Value, empty: &str) -> String {
    if value.as_array().is_some_and(|values| !values.is_empty()) {
        value.to_string()
    } else {
        empty.to_owned()
    }
}

fn row_restrictions(value: &Value) -> String {
    if value.is_null()
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_str() == Some("unrestricted")
    {
        "unrestricted".to_owned()
    } else {
        value.to_string()
    }
}

pub(crate) fn stated_actor_grant(grant: &Value) -> Option<(&'static str, String)> {
    let acting_for = grant.get("actingFor")?.as_object()?;
    let rendered = match acting_for
        .get("sourceLabel")
        .filter(|value| value.is_string())
    {
        Some(label) => format!("required (source label {label})"),
        None => "required".to_owned(),
    };
    Some(("stated actor", rendered))
}

pub(crate) fn caller_gates(permission: &Value) -> Vec<(&'static str, String)> {
    vec![
        (
            "actor kind",
            permission["actorKind"]
                .as_str()
                .unwrap_or("not declared")
                .to_owned(),
        ),
        (
            "requester clients",
            json_list_or(&permission["requesterClients"], "any"),
        ),
        (
            "principal claim",
            permission["principalClaim"]
                .as_str()
                .unwrap_or("none")
                .to_owned(),
        ),
        (
            "required scopes (all)",
            json_list_or(&permission["requiredScopes"], "unrestricted"),
        ),
        (
            "allowed purposes (any)",
            json_list_or(&permission["requiredPurposes"], "unrestricted"),
        ),
    ]
}

fn permission_gates(permission: &Value) -> Vec<(&'static str, String)> {
    let mut gates = caller_gates(permission);
    if let Some(stated_actor) = stated_actor_grant(permission) {
        gates.push(stated_actor);
    }
    if permission["taskGrant"].is_object() {
        gates.push((
            "task grant source issuer",
            text(&permission["taskGrant"]["sourceIssuer"]).to_owned(),
        ));
        if permission["taskGrant"]["permissions"]
            .as_array()
            .is_some_and(|permissions| !permissions.is_empty())
        {
            let permissions = items(&permission["taskGrant"]["permissions"])
                .map(|grant| {
                    format!(
                        "{}: {}",
                        text(&grant["collection"]),
                        names(&grant["operations"], "id")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            gates.push(("task grant permissions", permissions));
        }
    } else {
        gates.push(("task grant", "none".to_owned()));
    }
    gates
}

fn action_permissions(value: &Value, depth: usize, lines: &mut Lines) {
    for permission in items(value) {
        lines.listed(
            depth,
            &format!(
                "Action profile {}: {}{}",
                text(&permission["profileId"]),
                names(&permission["operations"], "id"),
                if permission["default"] == true {
                    " (default)"
                } else {
                    ""
                }
            ),
        );
        lines.pairs_at(depth + 1, &permission_gates(permission));
        lines.pairs_at(
            depth + 1,
            &[("results", names(&permission["results"], "id"))],
        );
        for target in items(&permission["targets"]) {
            lines.listed(
                depth + 1,
                &format!(
                    "target {}: {} from {}",
                    text(&target["recordType"]),
                    text(&target["operation"]),
                    target["source"]
                ),
            );
            lines.pairs_at(
                depth + 2,
                &[(
                    "row restrictions (all)",
                    row_restrictions(&target["rowBoundaries"]),
                )],
            );
        }
    }
}

fn proposal_permissions(
    value: &Value,
    action_inputs: &Value,
    show_attestations: bool,
    depth: usize,
    lines: &mut Lines,
) {
    for permission in items(value) {
        lines.listed(
            depth,
            &format!(
                "Proposal profile {}: {}{}",
                text(&permission["profileId"]),
                names(&permission["operations"], "id"),
                if permission["default"] == true {
                    " (default)"
                } else {
                    ""
                }
            ),
        );
        let mut fields = permission_gates(permission);
        fields.extend([
            (
                "party",
                permission["party"]
                    .as_str()
                    .unwrap_or("unrestricted")
                    .to_owned(),
            ),
            (
                "submits for",
                if permission["submitsForAnyone"] == true {
                    "anyone"
                } else {
                    "the submitter"
                }
                .to_owned(),
            ),
            (
                "readable context fields",
                names(&permission["readableContextFields"], "id"),
            ),
            (
                "readable inputs",
                names(&permission["readableInputs"], "id"),
            ),
            (
                "writable inputs",
                if permission.get("writableInputs").is_none()
                    || permission["writableInputs"].is_null()
                {
                    format!("all Action inputs ({})", names(action_inputs, "id"))
                } else {
                    names(&permission["writableInputs"], "id")
                },
            ),
            (
                "readable attachments",
                names(&permission["readableAttachments"], "id"),
            ),
            (
                "writable attachments",
                names(&permission["writableAttachments"], "id"),
            ),
        ]);
        if show_attestations {
            let attestations = items(&permission["attests"])
                .map(|attestation| {
                    format!(
                        "{} ({})",
                        text(&attestation["guard"]),
                        text(&attestation["sourceLabel"])
                    )
                })
                .collect::<Vec<_>>();
            fields.push((
                "attests",
                if attestations.is_empty() {
                    "none".to_owned()
                } else {
                    attestations.join(", ")
                },
            ));
        }
        lines.pairs_at(depth + 1, &fields);
        for target in items(&permission["targets"]) {
            lines.listed(
                depth + 1,
                &format!("target {}", text(&target["recordType"])),
            );
            lines.pairs_at(
                depth + 2,
                &[(
                    "row restrictions (all)",
                    row_restrictions(&target["rowBoundaries"]),
                )],
            );
        }
    }
}

fn system_apply_grant(grant: &Value, depth: usize, lines: &mut Lines) {
    lines.item_at(depth, "system apply grant");
    lines.pairs_at(
        depth + 1,
        &[
            ("action", text(&grant["actionId"]).to_owned()),
            ("action revision", text(&grant["actionRevision"]).to_owned()),
            ("grant revision", text(&grant["revision"]).to_owned()),
        ],
    );
    for target in items(&grant["targets"]) {
        lines.listed(
            depth + 1,
            &format!(
                "{} {}",
                text(&target["operation"]),
                text(&target["recordType"])
            ),
        );
        lines.pairs_at(
            depth + 2,
            &[
                ("writable fields", names(&target["fields"], "id")),
                ("readable fields", names(&target["readFields"], "id")),
            ],
        );
    }
}

pub(crate) fn datasets(value: &Value, lines: &mut Lines) {
    if items(value).next().is_none() {
        return;
    }
    lines.heading("Statistical dataset access:");
    for dataset in items(value) {
        lines.item(text(&dataset["dataset"]));
        lines.pairs_at(
            2,
            &[
                ("read live", names(&dataset["readLive"], "id")),
                ("read exact", names(&dataset["readExact"], "id")),
                ("publish", names(&dataset["publish"], "id")),
                ("read releases", names(&dataset["readReleases"], "id")),
            ],
        );
        // Access explanations retain the owning compiled profiles.
        for profile in items(&dataset["accessProfiles"]) {
            lines.pairs_at(
                2,
                &[
                    ("profile", text(&profile["id"]).into()),
                    ("principal claim", text(&profile["principalClaim"]).into()),
                    ("required scopes", names(&profile["requiredScopes"], "id")),
                    (
                        "required purposes",
                        names(&profile["requiredPurposes"], "id"),
                    ),
                ],
            );
        }
    }
}

fn routes(value: &Value, lines: &mut Lines) {
    lines.heading("Routes:");
    for route in items(&value["routes"]) {
        lines.item(&format!(
            "{} {}",
            text(&route["method"]),
            text(&route["path"])
        ));
        lines.pairs_at(
            2,
            &[
                ("operation", text(&route["id"]).into()),
                ("profiles", names(&route["accessProfiles"], "id")),
            ],
        );
        let headers = [
            ("requiresIdempotencyKey", "Idempotency-Key"),
            ("requiresIfMatch", "If-Match"),
        ]
        .into_iter()
        .filter_map(|(key, header)| (route[key] == true).then_some(header))
        .collect::<Vec<_>>();
        if !headers.is_empty() {
            lines.pairs_at(2, &[("required headers", headers.join(", "))]);
        }
    }
}

fn queries(value: &Value, lines: &mut Lines) {
    lines.heading("Queries:");
    if items(&value["operations"]).next().is_none() {
        lines.bullet("No query operations declared.");
    }
    for operation in items(&value["operations"]) {
        lines.item(text(&operation["id"]));
        lines.pairs_at(
            2,
            &[
                ("record type", text(&operation["recordType"]).into()),
                ("profile", text(&operation["profile"]).into()),
                ("readable fields", names(&operation["apiFields"], "field")),
                (
                    "filterable fields",
                    names(&operation["filterable"], "field"),
                ),
                ("sortable fields", names(&operation["sortable"], "field")),
            ],
        );
    }
}

fn events(value: &Value, lines: &mut Lines) {
    lines.heading("Event deliveries:");
    if items(&value["deliveries"]).next().is_none() {
        lines.bullet("No event deliveries declared.");
    }
    for delivery in items(&value["deliveries"]) {
        lines.item(text(&delivery["id"]));
        lines.pairs_at(
            2,
            &[
                ("phase", text(&delivery["phase"]).into()),
                ("handler type", text(&delivery["handlerType"]).into()),
                (
                    "destination",
                    delivery["destinationId"]
                        .as_str()
                        .unwrap_or("local handler")
                        .into(),
                ),
            ],
        );
        if delivery.get("transitions").is_some() {
            lines.pairs_at(2, &[("transitions", names(&delivery["transitions"], "id"))]);
        }
        if delivery["includesRecordValues"] == false {
            if delivery["owner"]["type"] == "statistical-dataset" {
                lines.prose(
                    2,
                    "Statistical release identifiers only; no cells, measures or Record values.",
                );
            } else {
                lines.prose(2, "Proposal metadata only; no Record values.");
            }
            lines.pairs_at(
                2,
                &[("envelope fields", names(&delivery["envelopeFields"], "id"))],
            );
        } else {
            lines.pairs_at(
                2,
                &[(
                    "projected fields",
                    names(&delivery["projectionFields"], "id"),
                )],
            );
        }
        if let Some(condition) = delivery.get("when").filter(|value| !value.is_null()) {
            let mut parts = Vec::new();
            if let Some(changed) = condition.get("changed").and_then(Value::as_array) {
                if !changed.is_empty() {
                    let names = changed
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("changed: {names}"));
                }
            }
            if let Some(changed_any) = condition.get("changedAny").and_then(Value::as_array) {
                if !changed_any.is_empty() {
                    let names = changed_any
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("any changed: {names}"));
                }
            }
            for (side, label) in [("before", "before"), ("after", "after")] {
                if let Some(pred) = condition.get(side).filter(|v| !v.is_null()) {
                    let text = match serde_json::from_value::<
                        registry_platform_predicate::PredicateExpr,
                    >(pred.clone())
                    {
                        Ok(expr) => registry_platform_predicate::explain_predicate(&expr),
                        Err(_) => pred.to_string(),
                    };
                    parts.push(format!("{label}: {text}"));
                }
            }
            let summary = if parts.is_empty() {
                condition.to_string()
            } else {
                parts.join("; ")
            };
            lines.pairs_at(2, &[("condition", summary)]);
        }
    }
}

fn lifecycle(value: &Value, lines: &mut Lines) {
    for lifecycle in items(&value["lifecycles"]) {
        lines.heading(text(&lifecycle["label"]));
        lines.heading("States:");
        for state in items(&lifecycle["states"]) {
            lines.item(text(&state["id"]));
            for turn in items(&state["turns"]) {
                lines.listed(
                    2,
                    &format!("turn {}: {}", text(&turn["turn"]), text(&turn["condition"])),
                );
            }
            for status in items(&state["statuses"]) {
                lines.listed(
                    2,
                    &format!(
                        "status {}: {}",
                        text(&status["status"]),
                        text(&status["condition"])
                    ),
                );
            }
        }
        lines.heading("Transitions:");
        for transition in items(&lifecycle["transitions"]) {
            lines.item(&format!(
                "{}: {} -> {}",
                text(&transition["event"]),
                text(&transition["from"]),
                text(&transition["to"])
            ));
            lines.prose(2, text(&transition["guard"]));
            if transition["recoveryReasons"]
                .as_array()
                .is_some_and(|reasons| !reasons.is_empty())
            {
                lines.pairs_at(
                    2,
                    &[("recovers", names(&transition["recoveryReasons"], ""))],
                );
            }
        }
        lines.heading("Enforcement:");
        for layer in items(&lifecycle["enforcement"]) {
            lines.item(text(&layer["id"]));
            lines.prose(2, text(&layer["description"]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn action_summary_names_the_submit_guard_and_which_profiles_attest_it() {
        let value = json!([{
            "id":"file-application",
            "execution":{"mode":"proposal","proposal":{
                "review":{"type":"none"},
                "application":{"mode":"manual"},
                "submitGuards":{"identity":[{"id":"applicant-identity","label":"Applicant identity"}]},
                "permissions":[
                    {"profileId":"connector","operations":["get","submit"],
                     "attests":[{"guard":"applicant-identity","sourceLabel":"Third-party portal"}]},
                    {"profileId":"reader","operations":["get"]}
                ]
            }}
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        let text = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains("Submit guard applicant-identity: Applicant identity"),
            "{rendered}"
        );
        assert!(
            rendered.lines().any(|line| {
                line.contains("attests") && line.contains("applicant-identity (Third-party portal)")
            }),
            "{rendered}"
        );
        assert!(
            rendered
                .lines()
                .any(|line| line.contains("attests") && line.ends_with("none")),
            "{rendered}"
        );
    }

    #[test]
    fn action_summary_names_a_current_date_offset() {
        let value = json!([{
            "id":"renew", "execution":{"mode":"immediate"}, "inputs":[],
            "plan":{"effects":[]},
            "commitGuards":[{
                "input":"licence", "revisionUnchanged":false,
                "when":{"field":"valid-through", "atLeast":{"today":{"offsetDays":30}}}
            }],
            "permissions":[]
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        let text = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains("valid-through is at least today plus 30 days"),
            "{rendered}"
        );
    }

    #[test]
    fn action_summary_names_a_current_date_month_offset() {
        let value = json!([{
            "id":"renew", "execution":{"mode":"immediate"}, "inputs":[],
            "plan":{"effects":[]},
            "commitGuards":[{
                "input":"licence", "revisionUnchanged":false,
                "when":{"field":"valid-through", "atMost":{"today":{"offsetMonths":-3}}}
            }],
            "permissions":[]
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        let text = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains("valid-through is at most today minus 3 months"),
            "{rendered}"
        );
    }

    #[test]
    fn permission_gates_quote_literal_identifiers_and_label_empty_lists() {
        for identifiers in [
            json!(["none"]),
            json!(["any"]),
            json!(["unrestricted"]),
            json!(["none", "any", "unrestricted"]),
        ] {
            let expected = identifiers.to_string();
            let literal = permission_gates(&json!({
                "requesterClients": identifiers.clone(),
                "requiredScopes": identifiers.clone(),
                "requiredPurposes": identifiers
            }));
            for label in [
                "requester clients",
                "required scopes (all)",
                "allowed purposes (any)",
            ] {
                assert_eq!(
                    literal.iter().find_map(
                        |(candidate, value)| (*candidate == label).then_some(value.as_str())
                    ),
                    Some(expected.as_str())
                );
            }
        }

        for empty in [
            permission_gates(&json!({
                "requesterClients": [],
                "requiredScopes": [],
                "requiredPurposes": []
            })),
            permission_gates(&json!({})),
        ] {
            for (label, expected) in [
                ("requester clients", "any"),
                ("required scopes (all)", "unrestricted"),
                ("allowed purposes (any)", "unrestricted"),
            ] {
                assert_eq!(
                    empty.iter().find_map(
                        |(candidate, value)| (*candidate == label).then_some(value.as_str())
                    ),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    fn lifecycle_summary_renders_every_possible_turn_and_its_condition() {
        let value = json!({"lifecycles": [registry_breg::lifecycle::proposal_lifecycle()]});
        let mut lines = Lines::new();
        lifecycle(&value, &mut lines);
        let rendered = lines.finish();
        for expected in [
            "States:",
            "draft",
            "turn party: Always while the Proposal is in this state.",
            "submitted",
            "turn official:",
            "turn nobody:",
            "status draft:",
            "status awaiting-party:",
            "status in-review:",
            "status approved:",
            "status processing:",
            "status applied:",
            "status rejected:",
            "status cancelled:",
            "Transitions:",
            "recovers",
            "dependency-outage",
            "lease-expired",
            "Enforcement:",
        ] {
            assert!(
                rendered.contains(expected),
                "missing lifecycle detail {expected}: {rendered}"
            );
        }
    }

    #[test]
    fn event_summary_distinguishes_record_projection_from_proposal_metadata() {
        let schema = registry_breg::proposal_hooks::proposal_event_schema();
        let fields = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>();
        let value = json!({"deliveries":[
            {"id":"record-delivery", "phase":"after", "handlerType":"url", "destinationId":"record-observer",
                "projectionFields":["address-line"]},
            {"id":"proposal-delivery", "phase":"after", "handlerType":"url", "destinationId":"proposal-observer",
                "envelopeFields":fields, "includesRecordValues":false}
        ]});
        let mut lines = Lines::new();
        events(&value, &mut lines);
        let rendered = lines.finish();
        for expected in [
            "handler type",
            "url",
            "projected fields",
            "address-line",
            "Proposal metadata only; no Record values.",
            "envelope fields",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected}: {rendered}"
            );
        }
        for field in fields {
            assert!(rendered.contains(field), "missing envelope field {field}");
        }
    }

    #[test]
    fn event_summary_names_release_identifiers_without_proposal_wording() {
        let schema = registry_breg::release_hooks::release_event_schema();
        let fields = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>();
        let value = json!({"deliveries":[
            {"id":"release-delivery", "owner":{"type":"statistical-dataset","dataset":"births"},
                "phase":"after", "handlerType":"url", "destinationId":"release-observer",
                "transitions":["published","withdrawn"],
                "envelopeFields":fields, "includesRecordValues":false}
        ]});
        let mut lines = Lines::new();
        events(&value, &mut lines);
        let rendered = lines.finish();
        assert!(
            rendered.contains("Statistical release identifiers only"),
            "{rendered}"
        );
        assert!(!rendered.contains("Proposal metadata"), "{rendered}");
        for field in fields {
            assert!(rendered.contains(field), "missing envelope field {field}");
        }
    }

    #[test]
    fn stated_actor_grant_quotes_arbitrary_source_labels_and_omits_ordinary_grants() {
        for (grant, expected) in [
            (json!({}), None),
            (json!({"actingFor": null}), None),
            (json!({"actingFor": {}}), Some("required")),
            (
                json!({"actingFor": {"sourceLabel": "permits-procedure"}}),
                Some(r#"required (source label "permits-procedure")"#),
            ),
            (
                json!({"actingFor": {"sourceLabel": "none"}}),
                Some(r#"required (source label "none")"#),
            ),
            (
                json!({"actingFor": {"sourceLabel": ""}}),
                Some(r#"required (source label "")"#),
            ),
        ] {
            assert_eq!(
                stated_actor_grant(&grant),
                expected.map(|value| ("stated actor", value.to_owned()))
            );
        }

        let tricky = "portal \"A\"\nline\t\x1b[31m\u{202e}";
        let grants = |operations: &[&str]| {
            json!([
                {
                    "profileId": "stating-service",
                    "operations": operations,
                    "actingFor": {"sourceLabel": tricky}
                },
                {"profileId": "ordinary-reader", "operations": operations}
            ])
        };
        let value = json!([{
            "id": "submit-change",
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "permissions": grants(&["get", "submit"])
                }
            },
            "inputs": [],
            "plan": {"effects": []},
            "permissions": grants(&["start"])
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        let expected_suffix = r#"required (source label "portal \"A\"\nline\t\u001b[31m\u{202e}")"#;
        let stated_lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("stated actor"))
            .collect();
        assert_eq!(stated_lines.len(), 2, "{rendered}");
        assert!(
            stated_lines
                .iter()
                .all(|line| line.ends_with(expected_suffix)),
            "{rendered}"
        );
    }

    #[test]
    fn model_summary_prints_field_rules_in_plain_words() {
        let value = json!({
            "kind": "BRegModelExplanation",
            "registryId": "persons",
            "recordTypes": [{
                "id": "person",
                "apiName": "person",
                "mutationMode": "direct",
                "classification": "personal",
                "fields": [
                    {
                        "id": "spouse-name",
                        "classification": "personal",
                        "required": false,
                        "requiredWhen": {
                            "field": "marital-status",
                            "in": ["married", "civil-partnership"]
                        }
                    },
                    {
                        "id": "date-of-death",
                        "classification": "personal",
                        "required": false,
                        "allowedWhen": {
                            "field": "vital-status",
                            "equals": "deceased"
                        }
                    },
                    {
                        "id": "plain-field",
                        "classification": "public",
                        "required": true
                    }
                ]
            }],
            "actions": [],
            "statisticalDatasets": []
        });
        let mut lines = Lines::new();
        model(&value, &mut lines);
        let rendered = lines.finish();
        assert!(
            rendered.contains(
                "spouse-name is required when marital-status is married or civil-partnership"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains("date-of-death must be empty unless vital-status is deceased"),
            "{rendered}"
        );
        assert!(
            rendered.contains("plain-field: public, required"),
            "{rendered}"
        );
    }

    #[test]
    fn action_summary_prints_input_rules_in_plain_words() {
        let value = json!([{
            "id": "record-marriage",
            "execution": { "mode": "immediate" },
            "inputs": [
                {
                    "id": "spouse-name",
                    "requiredWhen": { "field": "marital-status", "equals": "married" },
                    "allowedWhen": { "field": "marital-status", "in": ["married", "civil-partnership"] }
                },
                {
                    "id": "termination-reason",
                    "derivedRequiredWhen": { "field": "status", "equals": "terminated" },
                    "derivedAllowedWhen": { "field": "status", "equals": "terminated" }
                }
            ],
            "plan": { "effects": [] },
            "permissions": []
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        assert!(
            rendered.contains("spouse-name is required when marital-status is married"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "spouse-name must be empty unless marital-status is married or civil-partnership"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains("termination-reason is required when status is terminated"),
            "{rendered}"
        );
        assert!(
            rendered.contains("termination-reason must be empty unless status is terminated"),
            "{rendered}"
        );
    }

    #[test]
    fn action_summary_prints_the_stored_range_of_an_input() {
        let value = json!([{
            "id": "register",
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "age", "storedRange": { "minimum": 0, "maximum": 130 } },
                { "id": "siblings", "storedRange": { "minimum": 1 } },
                { "id": "balance", "storedRange": { "maximum": -5 } },
                { "id": "name" }
            ],
            "plan": { "effects": [] },
            "permissions": []
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        for expected in [
            "age must be from 0 to 130",
            "siblings must be 1 or more",
            "balance must be -5 or less",
        ] {
            assert!(rendered.contains(expected), "{rendered}");
        }
        assert!(!rendered.contains("name must be"), "{rendered}");
    }

    #[test]
    fn action_summary_lists_applicable_availability_stages() {
        let value = json!([{
            "id": "enroll-household",
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": { "type": "none" },
                    "application": { "mode": "manual" },
                    "attachments": { "proof": {} },
                    "permissions": []
                }
            },
            "inputs": [{
                "id": "reason",
                "requiredWhen": { "field": "status", "equals": "closed" }
            }],
            "plan": {
                "type": "scripted",
                "actionPlan": {
                    "source": "enroll.rhai",
                    "writes": [{ "operation": "create", "targetRecordType": "household", "fields": [] }]
                }
            },
            "commitGuards": [{ "input": "person", "revisionUnchanged": true }],
            "dependencies": { "evidence": [{ "id": "residency" }] },
            "permissions": []
        }]);
        let mut lines = Lines::new();
        actions(&value, &mut lines);
        let rendered = lines.finish();
        for expected in [
            "authority (dry-run)",
            "guards (dry-run)",
            "input-rules (dry-run)",
            "plan (dry-run)",
            "record-rules (dry-run)",
            "write-boundary (dry-run)",
            "uniqueness (dry-run)",
            "identifiers (dry-run)",
            "attachments (dry-run)",
            "evidence (external-call)",
        ] {
            assert!(
                rendered.contains(expected),
                "missing stage {expected} in:\n{rendered}"
            );
        }

        let minimal = json!([{
            "id": "noop",
            "execution": { "mode": "immediate" },
            "inputs": [],
            "plan": { "effects": [] },
            "commitGuards": [],
            "dependencies": { "evidence": [] },
            "permissions": []
        }]);
        let mut lines = Lines::new();
        actions(&minimal, &mut lines);
        let rendered = lines.finish();
        assert!(rendered.contains("authority (dry-run)"), "{rendered}");
        assert!(!rendered.contains("evidence (external-call)"), "{rendered}");
        assert!(!rendered.contains("guards (dry-run)"), "{rendered}");
    }
}
