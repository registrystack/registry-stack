// SPDX-License-Identifier: Apache-2.0
//! Journey steps that the BReg project's own HTTP contract refuses.
//!
//! The contract is the OpenAPI document `bregctl` generates for the project,
//! so the paths, API names and members here are the ones the registry serves.
//! Only a step that expects success is judged: a step that expects a refusal
//! may be wrong on purpose. Values are left to the run, because a value may
//! come from an earlier capture.

use anyhow::{ensure, Context, Result};
use registry_platform_yaml::escape_pointer_segment;
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path, sync::atomic::AtomicBool};

use super::plan::{Journey, Product, SemanticRefusal, Step};

/// The most routes a refusal prints.
const PRINTED_ROUTES: usize = 12;
/// References followed from one schema before the walk gives up.
const MAXIMUM_REFERENCES: usize = 16;

/// Generates the OpenAPI document of `project` with its owning tool.
pub(super) fn generate(bregctl: &Path, project: &Path, terminate: &AtomicBool) -> Result<Value> {
    let scratch = tempfile::tempdir()?;
    let output = scratch.path().join("contract");
    let (status, report) = super::products::tool_report(
        bregctl,
        "bregctl",
        "generate",
        &[
            "openapi".as_ref(),
            project.as_os_str(),
            "--output".as_ref(),
            output.as_os_str(),
        ],
        terminate,
    )?;
    ensure!(
        status.success() && report["ok"] == true,
        "bregctl generate openapi did not complete"
    );
    let document = fs::read(output.join("generated/openapi.json"))
        .context("bregctl generate openapi wrote no document")?;
    serde_json::from_slice(&document).context("the generated OpenAPI document is not JSON")
}

/// The first step that expects success from a request the contract refuses.
pub(super) fn refused_step(journeys: &[Journey], contract: &Value) -> Option<SemanticRefusal> {
    journeys.iter().enumerate().find_map(|(journey, authored)| {
        authored
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| step.product == Product::Breg && step.expect.success())
            .find_map(|(index, step)| {
                refusal(
                    step,
                    &format!("/journeys/{journey}/steps/{index}"),
                    contract,
                )
            })
    })
}

fn refusal(step: &Step, pointer: &str, contract: &Value) -> Option<SemanticRefusal> {
    let path = plain_path(&step.path).filter(|path| captures_only_ids(path, contract))?;
    let method = reqwest::Method::from(&step.method);
    let operation = method.as_str().to_ascii_lowercase();
    let routes: Vec<&str> = contract["paths"]
        .as_object()?
        .iter()
        .filter(|(route, operations)| {
            operations.get(&operation).is_some() && matches_route(path, route)
        })
        .map(|(route, _)| route.as_str())
        .collect();
    if routes.is_empty() {
        return Some(SemanticRefusal::new(
            format!("{pointer}/path"),
            format!(
                "Step `{}` expects success, but the BReg project serves no {method} {path}.",
                step.id
            ),
            format!("Use a path the project serves: {}.", served(contract, path)),
        ));
    }
    // A step without a body lacks every member that the contract requires.
    let none = Value::Object(serde_json::Map::new());
    let body = step.body.as_ref().or(step.raw.is_none().then_some(&none))?;
    // The contract leaves these forms of a call out, so the run judges them.
    if ["observeReceipt", "settleReceipt"]
        .iter()
        .any(|form| body.get(form).is_some())
    {
        return None;
    }
    let mut fault = None;
    for route in routes {
        let schema = contract
            .pointer(&format!(
                "/paths/{}/{operation}/requestBody/content/application~1json/schema",
                escape_pointer_segment(route)
            ))
            .map(|schema| body_fault(contract, schema, body, String::new()));
        // Another route with this shape takes the body, or says nothing of it.
        fault = Some((route, schema??));
    }
    let (
        route,
        BodyFault {
            holder,
            member,
            kind,
        },
    ) = fault?;
    let place = if holder.is_empty() {
        "the body".to_owned()
    } else {
        format!("`{holder}` of the body")
    };
    let expects = format!("Step `{}` expects success, but {method} {route}", step.id);
    Some(match kind {
        FaultKind::Unknown { accepted } => SemanticRefusal::new(
            format!("{pointer}/body{holder}/{}", escape_pointer_segment(&member)),
            format!("{expects} does not accept the member `{member}` in {place}."),
            if accepted.is_empty() {
                format!("Remove it: {place} takes no members.")
            } else {
                format!(
                    "Use only the members that {place} takes: {}.",
                    accepted.into_iter().collect::<Vec<_>>().join(", ")
                )
            },
        ),
        FaultKind::Missing => {
            let conditions = format!("{route}/target-conditions");
            let source = if member == "preconditions" && contract["paths"][&conditions].is_object()
            {
                format!(" An earlier step gets it from POST {conditions}: for each input there, capture `/preconditions/INPUT/ifMatch` of the answer and send it back in the same place.")
            } else {
                String::new()
            };
            SemanticRefusal::new(
                format!("{pointer}/body{holder}"),
                format!("{expects} requires the member `{member}` in {place}."),
                format!("Add it.{source}"),
            )
        }
    })
}

/// The path without its query. A path that the run would rewrite, with an
/// escape or a dot segment, is left to the run.
pub(super) fn plain_path(path: &str) -> Option<&str> {
    let path = path.split(['?', '#']).next()?;
    (!path.contains('%')
        && !path
            .split('/')
            .any(|segment| [".", ".."].contains(&segment)))
    .then_some(path)
}

/// Whether the first captured value stands where the routes before it take an
/// ID. Elsewhere it can hold a part of the path that only the run knows.
fn captures_only_ids(path: &str, contract: &Value) -> bool {
    let authored: Vec<&str> = path.split('/').collect();
    let Some(capture) = authored.iter().position(|segment| segment.contains("{{")) else {
        return true;
    };
    let mut beside = contract["paths"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(route, _)| route.split('/').collect::<Vec<_>>())
        .filter(|route| route.len() > capture && route[..capture] == authored[..capture])
        .peekable();
    beside.peek().is_none() || beside.any(|route| route[capture].contains('{'))
}

/// Whether an authored path can reach a route. A segment with a captured value
/// can hold anything.
fn matches_route(path: &str, route: &str) -> bool {
    let (mut authored, mut served) = (path.split('/'), route.split('/'));
    loop {
        match (authored.next(), served.next()) {
            (None, None) => return true,
            (Some(authored), Some(served)) => {
                let matches = authored.contains("{{")
                    || match (served.find('{'), served.rfind('}')) {
                        (Some(start), Some(end)) => {
                            let (before, after) = (&served[..start], &served[end + 1..]);
                            authored.len() > before.len() + after.len()
                                && authored.starts_with(before)
                                && authored.ends_with(after)
                        }
                        _ => authored == served,
                    };
                if !matches {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// The routes beside `path`, or the project's Record types and Actions when
/// nothing is served beside it.
fn served(contract: &Value, path: &str) -> String {
    let collection = |route: &str| route.split('/').nth(2).map(str::to_owned);
    let wanted = collection(path);
    let routes = |keep: &dyn Fn(&str) -> bool| -> Vec<String> {
        contract["paths"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(route, _)| keep(route))
            .flat_map(|(route, operations)| {
                operations
                    .as_object()
                    .into_iter()
                    .flat_map(|operations| operations.keys())
                    .filter(|method| {
                        ["get", "post", "put", "patch", "delete"].contains(&method.as_str())
                    })
                    .map(move |method| format!("{} {route}", method.to_ascii_uppercase()))
            })
            .collect()
    };
    let mut found = routes(&|route| wanted.is_some() && collection(route) == wanted);
    if found.is_empty() {
        found =
            routes(&|route| route.starts_with("/v1/records/") || route.starts_with("/v1/actions/"));
    }
    let more = found.len().saturating_sub(PRINTED_ROUTES);
    found.truncate(PRINTED_ROUTES);
    let mut found = found.join(", ");
    if more > 0 {
        found.push_str(&format!(" and {more} more"));
    }
    found
}

/// A member that keeps the contract from accepting a body.
struct BodyFault {
    /// The JSON pointer of the object it is about, inside the body.
    holder: String,
    member: String,
    kind: FaultKind,
}

enum FaultKind {
    /// A closed object does not declare the member.
    Unknown { accepted: BTreeSet<String> },
    /// The object requires the member and the body leaves it out.
    Missing,
}

fn resolved<'a>(contract: &'a Value, mut schema: &'a Value) -> Option<&'a Value> {
    for _ in 0..MAXIMUM_REFERENCES {
        let Some(reference) = schema["$ref"].as_str() else {
            break;
        };
        schema = contract.pointer(reference.strip_prefix('#')?)?;
    }
    Some(schema)
}

/// Whether a branch is meant for another kind of value, such as the `create`
/// form of an item for an item whose `type` is `tombstone`.
fn other_form(contract: &Value, branch: &Value, value: &Value) -> bool {
    resolved(contract, branch)
        .and_then(|branch| branch["properties"].as_object())
        .into_iter()
        .flatten()
        .any(|(name, member)| {
            let fixed = member.get("const");
            fixed.is_some() && value.get(name).is_some() && fixed != value.get(name)
        })
}

fn body_fault(
    contract: &Value,
    schema: &Value,
    value: &Value,
    holder: String,
) -> Option<BodyFault> {
    let schema = resolved(contract, schema)?;
    match value {
        Value::Object(members) => {
            let declared = schema["properties"].as_object();
            let closed =
                schema["additionalProperties"] == false && schema["patternProperties"].is_null();
            for (name, value) in members {
                let fault = match declared.and_then(|declared| declared.get(name)) {
                    Some(schema) => body_fault(
                        contract,
                        schema,
                        value,
                        format!("{holder}/{}", escape_pointer_segment(name)),
                    ),
                    None if closed => Some(BodyFault {
                        holder: holder.clone(),
                        member: name.clone(),
                        kind: FaultKind::Unknown {
                            accepted: declared
                                .into_iter()
                                .flat_map(|declared| declared.keys().cloned())
                                .collect(),
                        },
                    }),
                    None => None,
                };
                if fault.is_some() {
                    return fault;
                }
            }
            let missing = schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|name| !members.contains_key(*name));
            if let Some(name) = missing {
                return Some(BodyFault {
                    holder,
                    member: name.to_owned(),
                    kind: FaultKind::Missing,
                });
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let fault = body_fault(
                    contract,
                    &schema["items"],
                    item,
                    format!("{holder}/{index}"),
                );
                if fault.is_some() {
                    return fault;
                }
            }
        }
        _ => return None,
    }
    let branches = |member: &str| schema[member].as_array().into_iter().flatten();
    if let Some(fault) =
        branches("allOf").find_map(|branch| body_fault(contract, branch, value, holder.clone()))
    {
        return Some(fault);
    }
    ["oneOf", "anyOf"].into_iter().find_map(|member| {
        // One branch that takes the body is enough. Otherwise the branch that
        // followed the body furthest names the mistake best: the deepest one,
        // then one that knows every member the body has, then the first.
        branches(member)
            .filter(|branch| !other_form(contract, branch, value))
            .map(|branch| body_fault(contract, branch, value, holder.clone()))
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .rev()
            .max_by_key(|fault| (fault.holder.len(), matches!(fault.kind, FaultKind::Missing)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn contract() -> Value {
        json!({
            "paths": {
                "/v1/records/boats": {
                    "get": {},
                    "post": {"requestBody": {"content": {"application/json": {"schema": {
                        "type": "object", "additionalProperties": false,
                        "properties": {"data": {"$ref": "#/components/schemas/boat-input"}}
                    }}}}}
                },
                "/v1/records/boats/{record_id}": {"get": {}},
                "/v1/records/boats:batch": {"post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "additionalProperties": false,
                    "properties": {"items": {"type": "array", "items": {"oneOf": [
                        {"type": "object", "additionalProperties": false, "required": ["data"], "properties": {
                            "type": {"const": "create"},
                            "data": {"$ref": "#/components/schemas/boat-input"}}},
                        {"type": "object", "additionalProperties": false, "required": ["recordId"], "properties": {
                            "type": {"const": "tombstone"}, "recordId": {"type": "string"}}}
                    ]}}}
                }}}}}},
                "/v1/actions/move-boat/proposals": {"post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "additionalProperties": false,
                    "properties": {"input": {"type": "object", "additionalProperties": false,
                        "properties": {"boat": {"type": "string"}, "newHarbour": {"type": "string"}}}}
                }}}}}},
                "/v1/actions/sell-boat": {"post": {"requestBody": {"content": {"application/json": {"schema": {"oneOf": [
                    {"$ref": "#/components/schemas/sell-boat"},
                    {"type": "object", "additionalProperties": false, "required": ["lookupReceipt"],
                        "properties": {"lookupReceipt": {"$ref": "#/components/schemas/sell-boat"}}}
                ]}}}}}},
                "/v1/actions/sell-boat/target-conditions": {"post": {}},
                "/v1/proposals/{proposal_id}/submit": {"post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "additionalProperties": false
                }}}}}}
            },
            "components": {"schemas": {
                "boat-input": {
                    "type": "object", "additionalProperties": false,
                    "properties": {"hullNumber": {"type": "string"}, "details": {"type": "object"}}
                },
                "sell-boat": {
                    "type": "object", "additionalProperties": false,
                    "required": ["input", "preconditions"],
                    "properties": {
                        "input": {"type": "object", "additionalProperties": false,
                            "required": ["boat"], "properties": {"boat": {"type": "string"}}},
                        "preconditions": {"type": "object"}
                    }
                }
            }}
        })
    }

    /// The refusal of one step as it prints: field, reason and remedy.
    fn check(step: Value) -> Option<String> {
        let mut step = step;
        step["id"] = json!("the-step");
        step["product"] = json!("breg");
        let journeys: Vec<Journey> =
            serde_json::from_value(json!([{"id": "journey", "steps": [step]}])).unwrap();
        refused_step(&journeys, &contract()).map(|refusal| refusal.to_string())
    }

    #[test]
    fn a_path_the_project_does_not_serve_is_refused_with_those_it_does() {
        assert_eq!(
            check(json!({
                "method": "POST", "path": "/v1/actions/move-boat:invoke", "body": {},
                "expect": {"status": 200}
            }))
            .unwrap(),
            "dev.yaml /journeys/0/steps/0/path: Step `the-step` expects success, but the BReg \
             project serves no POST /v1/actions/move-boat:invoke. Next: Use a path the project \
             serves: POST /v1/actions/move-boat/proposals, POST /v1/actions/sell-boat, POST \
             /v1/actions/sell-boat/target-conditions."
        );
        // The right path with a method it does not serve.
        assert!(check(json!({
            "method": "DELETE", "path": "/v1/records/boats/{{boat}}", "expect": {"status": 204}
        }))
        .is_some());
        // A captured ID does not hide a Record type that is not there.
        assert!(check(json!({
            "method": "GET", "path": "/v1/records/ships/{{ship}}", "expect": {"status": 200}
        }))
        .is_some());
        // Nothing is served beside this path.
        let refusal = check(json!({
            "method": "GET", "path": "/v1/record/boats", "expect": {"status": 200}
        }))
        .unwrap();
        assert!(refusal.contains("GET /v1/records/boats, "), "{refusal}");
        assert!(!refusal.contains("/v1/proposals/"), "{refusal}");
    }

    #[test]
    fn a_field_id_or_an_extra_member_is_refused_with_the_members_the_body_takes() {
        let create = |body: Value| {
            check(json!({
                "method": "POST", "path": "/v1/records/boats", "body": body,
                "expect": {"status": 201}
            }))
            .unwrap()
        };
        assert_eq!(
            create(json!({"data": {"hull-number": "N-100"}})),
            "dev.yaml /journeys/0/steps/0/body/data/hull-number: Step `the-step` expects success, \
             but POST /v1/records/boats does not accept the member `hull-number` in `/data` of \
             the body. Next: Use only the members that `/data` of the body takes: details, \
             hullNumber."
        );
        let refusal = create(json!({"data": {"hullNumber": "N-100"}, "attachments": {}}));
        assert!(refusal.contains("/steps/0/body/attachments: "), "{refusal}");
        assert!(refusal.ends_with("that the body takes: data."), "{refusal}");
        let refusal = check(json!({
            "method": "POST", "path": "/v1/proposals/{{proposal}}/submit", "body": {"note": "x"},
            "expect": {"status": 200}
        }))
        .unwrap();
        assert!(
            refusal.ends_with("Remove it: the body takes no members."),
            "{refusal}"
        );
        // The branch that has `data` names the mistake inside it.
        let refusal = check(json!({
            "method": "POST", "path": "/v1/records/boats:batch",
            "body": {"items": [{"type": "create", "data": {"hull-number": "N-100"}}]},
            "expect": {"status": 200}
        }))
        .unwrap();
        assert!(
            refusal.contains("/steps/0/body/items/0/data/hull-number: "),
            "{refusal}"
        );
    }

    #[test]
    fn a_step_without_a_required_member_is_refused_and_told_where_to_get_it() {
        let invoke = |body: Value| {
            check(json!({
                "method": "POST", "path": "/v1/actions/sell-boat", "body": body,
                "expect": {"status": 200}
            }))
        };
        assert_eq!(
            invoke(json!({"input": {"boat": "{{boat}}"}})).unwrap(),
            "dev.yaml /journeys/0/steps/0/body: Step `the-step` expects success, but POST \
             /v1/actions/sell-boat requires the member `preconditions` in the body. Next: Add it. \
             An earlier step gets it from POST /v1/actions/sell-boat/target-conditions: for each \
             input there, capture `/preconditions/INPUT/ifMatch` of the answer and send it back in \
             the same place."
        );
        let refusal = invoke(json!({"input": {}, "preconditions": {}})).unwrap();
        assert!(
            refusal.ends_with("requires the member `boat` in `/input` of the body. Next: Add it."),
            "{refusal}"
        );
        assert_eq!(
            invoke(json!({"input": {"boat": "{{boat}}"}, "preconditions": {"boat": "{{tag}}"}})),
            None
        );
        // The form an item says it has is the one that names what it lacks.
        let refusal = check(json!({
            "method": "POST", "path": "/v1/records/boats:batch",
            "body": {"items": [{"type": "tombstone"}]}, "expect": {"status": 200}
        }))
        .unwrap();
        assert!(
            refusal.contains("the member `recordId` in `/items/0`"),
            "{refusal}"
        );
        // No body at all.
        let refusal = check(json!({
            "method": "POST", "path": "/v1/actions/sell-boat", "expect": {"status": 200}
        }))
        .unwrap();
        assert!(
            refusal.contains("the member `input` in the body"),
            "{refusal}"
        );
        // Other forms of the same body, the last two not in the contract.
        for form in ["lookupReceipt", "observeReceipt", "settleReceipt"] {
            let body = json!({form: {"input": {"boat": "1"}, "preconditions": {}}});
            assert_eq!(invoke(body), None, "{form}");
        }
    }

    #[test]
    fn a_path_that_only_the_run_knows_is_left_to_it() {
        for path in [
            "/v1/./records/ships",
            "/v1/actions/../records/boats/{{boat}}",
            "/v1/records/%62oats",
            // A captured value can hold more than one segment.
            "/v1/{{route}}/proposals",
            "/v1/actions/{{call}}",
        ] {
            assert_eq!(
                check(json!({"method": "GET", "path": path, "expect": {"status": 200}})),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn a_step_the_contract_accepts_or_that_expects_a_refusal_passes() {
        for step in [
            json!({"method": "GET", "path": "/v1/records/boats?limit=1", "expect": {"status": 200}}),
            json!({"method": "GET", "path": "/v1/records/boats/{{boat}}", "expect": {"status": 200}}),
            json!({"method": "GET", "path": "/v1/records/{{route}}", "expect": {"status": 200}}),
            // An open object takes any member.
            json!({"method": "POST", "path": "/v1/records/boats",
                "body": {"data": {"hullNumber": "{{hull}}", "details": {"any": 1}}},
                "expect": {"status": 201}}),
            json!({"method": "POST", "path": "/v1/records/boats:batch",
                "body": {"items": [{"type": "tombstone", "recordId": "{{boat}}"}]},
                "expect": {"status": 200}}),
            // Wrong on purpose.
            json!({"method": "GET", "path": "/v1/records/ships", "expect": {"status": 404}}),
            json!({"method": "POST", "path": "/v1/records/boats", "body": {"extra": 1},
                "expect": {"status": [201, 400]}}),
        ] {
            assert_eq!(check(step.clone()), None, "{step}");
        }
    }
}
