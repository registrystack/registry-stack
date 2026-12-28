// SPDX-License-Identifier: Apache-2.0
//! A receipt query can never be parsed as an invocation on a previous server.
use super::*;

pub(crate) struct ProposalReceipt {
    pub settle: bool,
    pub binary: Option<(String, u64)>,
    pub action_revision: String,
    /// Absent only for Start, before an id and lifecycle revision exist.
    pub prior: Option<(i64, i64)>,
}

pub(super) async fn command_body(
    body: Body,
    maximum: usize,
    action: &CompiledAction,
    start: bool,
) -> Result<(Vec<u8>, Option<ProposalReceipt>), ()> {
    let bytes = bounded_body_to(body, maximum.saturating_add(512))
        .await
        .map_err(|_invalid_or_oversized_body| ())?;
    let parsed = parse_json_strict(&bytes);
    let Some(envelope) = parsed
        .as_ref()
        .ok()
        .and_then(Value::as_object)
        .filter(|o| o.contains_key("observeReceipt") || o.contains_key("settleReceipt"))
    else {
        return (bytes.len() <= maximum).then_some((bytes, None)).ok_or(());
    };
    if envelope.len() != 1 {
        return Err(());
    }
    let settle = envelope.contains_key("settleReceipt");
    let request = envelope
        .values()
        .next()
        .and_then(Value::as_object)
        .ok_or(())?;
    if request.len() != if start { 3 } else { 5 }
        || request.get("actionId").and_then(Value::as_str) != Some(&action.id)
    {
        return Err(());
    }
    let action_revision = request
        .get("actionRevision")
        .and_then(Value::as_str)
        .filter(|value| valid_digest(value))
        .ok_or(())?
        .to_owned();
    let prior = if start {
        None
    } else {
        let revision = request
            .get("revision")
            .and_then(Value::as_i64)
            .filter(|r| *r > 0)
            .ok_or(())?;
        let version = request
            .get("submissionVersion")
            .and_then(Value::as_i64)
            .filter(|v| (1..=i64::from(u32::MAX)).contains(v))
            .ok_or(())?;
        Some((revision, version))
    };
    let command = request.get("command").filter(|c| c.is_object()).ok_or(())?;
    let bytes = serde_json::to_vec(command).map_err(|_may_quote_command| ())?;
    if bytes.len() > maximum {
        return Err(());
    }
    Ok((
        bytes,
        Some(ProposalReceipt {
            settle,
            action_revision,
            prior,
            binary: None,
        }),
    ))
}

/// Recompute the same canonical binding without accepting file bytes or
/// creating a staged attachment. An older endpoint refuses the new query.
pub(in crate::api) async fn addition_receipt(
    headers: &HeaderMap,
    body: Body,
    action: &CompiledAction,
    media: &[String],
    maximum: u64,
) -> Result<(String, ProposalReceipt), ()> {
    if !single_content_type(headers, "application/json") {
        return Err(());
    }
    let (bytes, Some(mut receipt)) = command_body(body, 1024, action, false).await? else {
        return Err(());
    };
    let values = parse_json_strict(&bytes).map_err(|_may_quote_upload_details| ())?;
    if values.as_object().is_none_or(|o| o.len() != 3) {
        return Err(());
    }
    let content_type = values["contentType"]
        .as_str()
        .filter(|v| media.iter().any(|t| t == v))
        .ok_or(())?;
    let size = values["byteSize"]
        .as_u64()
        .filter(|n| (1..=maximum).contains(n))
        .ok_or(())?;
    let digest = values["sha256"]
        .as_str()
        .filter(|v| valid_digest(&format!("sha256:{v}")))
        .ok_or(())?;
    receipt.binary = Some((digest.to_owned(), size));
    Ok((content_type.to_owned(), receipt))
}

// Only the already filtered live operations are extended. Signed OpenAPI
// packages and their schema references stay independent of peer capabilities.
pub(in crate::api) fn describe_receipts(paths: &mut Map<String, Value>) {
    const REQUEST: &str = "/requestBody/content/application~1json/schema";
    const REPLY: &str = "/responses/200/content/application~1json/schema";
    for (path, methods) in paths {
        if path == "/v1/proposals/{proposal_id}/submissions/{submission_version}" {
            if let Some(get) = methods.get_mut("get") {
                get["x-registry-proposal-status"] = json!("submission-v1");
                if let Some(params) = get["parameters"].as_array_mut() {
                    params.push(json!({"name":"registry-proposal-status","in":"header","schema":{"const":"submission-v1"}}));
                }
                if let Some(schema) = get.pointer_mut(REPLY) {
                    let ordinary = schema.take();
                    *schema = json!({"oneOf":[ordinary,{"type":"object","additionalProperties":false,
                        "required":["id","actionId","actionRevision","effectDigest","submissionVersion","revision","disposition"],
                        "properties":{"id":{"type":"string","format":"uuid"},"actionId":{"type":"string"},
                            "actionRevision":{"type":"string"},"effectDigest":{"type":"string"},
                            "submissionVersion":{"type":"integer","minimum":1},"revision":{"type":"integer","minimum":1},
                            "disposition":{"enum":["pending","open-ask","changes-requested","rejected","cancelled","applied",
                                "blocked","needs-resubmission","superseded","ready-to-apply"]},
                            "askId":{"type":"string","format":"uuid"},"decision":{"type":"object"},
                            "results":{"type":"array","maxItems":16,"items":{"type":"object"}}}}]});
                }
            }
            continue;
        }
        let Some(post) = methods.get_mut("post") else {
            continue;
        };
        let start = path.starts_with("/v1/actions/") && path.ends_with("/proposals");
        let suffix = path
            .strip_prefix("/v1/proposals/{proposal_id}/")
            .unwrap_or("");
        let binary = suffix.starts_with("additions/");
        let supported = start
            || binary
            || matches!(
                suffix,
                "edit" | "submit" | "revise" | "rebase" | "retry" | "cancel" | "apply" | "messages"
            )
            || suffix.starts_with("additional-forms/")
            || (suffix.starts_with("asks/") && suffix.ends_with("/answer"));
        if !supported {
            continue;
        }
        let original = post.pointer(REQUEST).cloned();
        let command = if binary {
            if let Some(params) = post["parameters"].as_array_mut() {
                params.push(json!({"in":"query","name":"receipt","schema":{"const":"by-key-v1"},
                    "description":"Required for receipt requests. Send a content descriptor instead of file bytes."}));
            }
            json!({"type":"object","required":["contentType","byteSize","sha256"],"additionalProperties":false,"properties":{
                "contentType":{"type":"string"},"byteSize":{"type":"integer","minimum":1},"sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"}}})
        } else if let Some(schema) = &original {
            schema.clone()
        } else {
            continue;
        };
        if start {
            if let Some(params) = post["parameters"].as_array_mut() {
                params.push(json!({"in":"header","name":"registry-proposal-action-revision","schema":{"type":"string"}}));
            }
        }
        let mut properties = json!({"actionId":{"type":"string"},"actionRevision":{"type":"string","pattern":"^sha256:[a-f0-9]{64}$"},
            "command":command});
        if !start {
            properties["revision"] = json!({"type":"integer","minimum":1});
            properties["submissionVersion"] = json!({"type":"integer","minimum":1});
        }
        let request = json!({"type":"object","additionalProperties":false,
            "required":properties.as_object().unwrap().keys().collect::<Vec<_>>(),"properties":properties});
        let mut alternatives = original.into_iter().collect::<Vec<_>>();
        for mode in ["observeReceipt", "settleReceipt"] {
            alternatives.push(json!({"type":"object","additionalProperties":false,"required":[mode],"properties":{(mode):request}}));
        }
        post["x-registry-proposal-settlement"] = json!("by-key-v1");
        post["requestBody"]["content"]["application/json"]["schema"] =
            json!({"anyOf":alternatives});
        let status = if start { "201" } else { "200" };
        let Some(held) = post["responses"][status]
            .pointer("/content/application~1json/schema")
            .cloned()
        else {
            continue;
        };
        if start {
            post["responses"]["200"] =
                json!({"description":"Original keyed result or settlement marker"});
            // The original route determines whether the bound party is
            // echoed. Preserve that same grant-specific header on replay.
            if let Some(echo) = post["responses"]["201"].pointer("/headers/Registry-Acting-For") {
                post["responses"]["200"]["headers"]["Registry-Acting-For"] = echo.clone();
            }
        }
        post["responses"]["200"]["content"]["application/json"]["schema"] = json!({"oneOf":[held,
            {"type":"object","required":["settlement"],"additionalProperties":false,
            "properties":{"settlement":{"enum":["absent","prevented"]}}}]});
    }
}
