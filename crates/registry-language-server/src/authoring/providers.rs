// SPDX-License-Identifier: Apache-2.0
//! Enrich only a native result from the same admitted document. Version
//! labels are declaration facts, never a cross-product or runtime binding.
use super::*;
use crate::yaml::{parse_yaml, YamlScalar, YamlValue};
use registry_platform_yaml::{LocalId, Reader};
use serde_json::json;
use tower_lsp_server::ls_types::{Position, Range};

#[cfg(test)]
#[path = "providers/tests.rs"]
mod tests;

pub(super) fn document(text: &str, kind: &str) -> Option<YamlValue> {
    Reader::new("").scan(text.as_bytes()).ok()??;
    let parsed = parse_yaml(text).ok()?;
    (parsed.syntax_error.is_none() && parsed.value.get_scalar("kind")?.value == kind)
        .then_some(parsed.value)
}

fn channel(snapshot: &Snapshot, project: &str, key: &str, version: &str) -> Option<String> {
    let root = project.strip_suffix("notifications.yaml")?;
    let path = format!("{root}templates/{key}/{version}/template.yaml");
    let file = snapshot
        .files
        .iter()
        .find(|f| f.role == Role::Source && f.path == path)?;
    let meta = document(&file.text().ok()?, "NotificationsTemplate")?;
    if meta.get_scalar("apiVersion")?.value
        != "id.registrystack.org/formats/notifications/template/v1alpha1"
    {
        return None;
    }
    let value = &meta.get_scalar("channel")?.value;
    matches!(value.as_str(), "email" | "sms").then(|| value.clone())
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn version(product: &str, value: &str) -> bool {
    match product {
        "document-generation" => value
            .parse::<u32>()
            .is_ok_and(|v| v > 0 && value == v.to_string()),
        "notifications" => {
            value.len() <= 32
                && value
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && value.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')
                })
                && !value.split('.').any(str::is_empty)
        }
        "casework" => label(value),
        "evidence" => value == "assertion-derive/v1",
        _ => false,
    }
}

fn at_cursor(response: &Response, file: &str, range: Range) -> bool {
    response.position.as_ref().is_some_and(|cursor| {
        let position = Position::new(cursor.line, cursor.character);
        cursor.file == file && range.start <= position && position < range.end
    })
}

fn selected(response: &Response, file: &str, range: Range) -> bool {
    at_cursor(response, file, range)
        || response
            .locations
            .iter()
            .any(|l| l.file == file && l.relationship == "definition" && l.range == range)
}

fn row_matches(
    product: &str,
    response: &Response,
    file: &str,
    key: &YamlScalar,
    value: &YamlValue,
    revision: &YamlScalar,
) -> bool {
    if selected(response, file, key.range) || selected(response, file, revision.range) {
        return true;
    }
    let fields: &[&str] = match product {
        "document-generation" => &["entryFile", "schemaFile"],
        "evidence" => &["source"],
        _ => return false,
    };
    fields.iter().any(|field| {
        value
            .get_scalar(field)
            .is_some_and(|s| selected(response, file, s.range))
    }) || (product == "document-generation"
        && value
            .get("labels")
            .and_then(YamlValue::as_sequence)
            .is_some_and(|items| {
                items
                    .iter()
                    .filter_map(YamlValue::as_scalar)
                    .any(|label| selected(response, file, label.range))
            }))
}

fn refuse(response: &mut Response, status: Status, reason: &str) {
    response.coverage.status = status;
    response.coverage.reasons.push(reason.into());
    response.target = None;
    response.locations.clear();
    response.facts.clear();
    response.completions.clear();
}

pub(super) fn annotate(snapshot: &Snapshot, response: &mut Response) -> Result<(), Failure> {
    if matches!(response.coverage.status, Status::Stale | Status::Ambiguous) {
        return Ok(());
    }
    let unsupported = match snapshot.selection.rsplit('/').next() {
        Some("documents.yaml" | "adapter.yaml") => true,
        // Other editor projects can use an explicitly selected project.yaml.
        Some("project.yaml") => snapshot
            .files
            .iter()
            .find(|f| f.role == Role::Source && f.path == snapshot.selection)
            .and_then(|f| f.text().ok())
            .is_some_and(|s| document(&s, "AdapterProject").is_some()),
        _ => false,
    };
    if unsupported {
        refuse(
            response,
            Status::Unavailable,
            "Native references are unavailable for Registry Adapter and Document Store.",
        );
        return Ok(());
    }
    let Some(target) = &response.target else {
        return Ok(());
    };
    if response.coverage.status == Status::Unavailable {
        return Ok(());
    }
    let product = target.product.as_str();
    let (format, kind, field, member) = match product {
        "notifications" => ("v1alpha1", "NotificationsProject", "templates", "version"),
        "document-generation" => (
            "v1alpha1",
            "DocumentGenerationProject",
            "documentTypes",
            "version",
        ),
        "casework" => ("v1", "CaseworkProject", "reviewPolicies", "version"),
        "evidence" => ("v1alpha1", "EvidenceProject", "derivations", "interface"),
        _ => return Ok(()),
    };
    let Some(file) = snapshot
        .files
        .iter()
        .find(|f| f.role == Role::Source && f.path == target.project)
    else {
        return Ok(());
    };
    let text = file.text()?;
    let Some(doc) = document(&text, kind) else {
        return Ok(());
    };
    let api = format!("id.registrystack.org/formats/{product}/project/{format}");
    if doc.get_scalar("apiVersion").is_none_or(|s| s.value != api) {
        return Ok(());
    }
    let Some(items) = doc.get(field) else {
        return Ok(());
    };
    let rows: Vec<_> = match product {
        "notifications" | "document-generation" => items
            .as_sequence()
            .unwrap_or_default()
            .iter()
            .filter_map(|v| Some((v.get_scalar("id")?, v)))
            .collect(),
        _ => items
            .as_mapping()
            .unwrap_or_default()
            .iter()
            .map(|p| (&p.key, &p.value))
            .collect(),
    };
    // Access profiles and unversioned identities select a family. A first
    // definition returned by the native index is not a version selection.
    let family = product == "notifications"
        && target.container.is_none()
        && rows
            .iter()
            .filter(|(id, _)| id.value == target.key)
            .nth(1)
            .is_some()
        && (matches!(
            target.kind.as_str(),
            "template" | "Notifications template" | "notifications-template"
        ) || rows
            .iter()
            .any(|(id, _)| id.value == target.key && selected(response, &file.path, id.range)));
    if family
        && !rows.iter().any(|(id, value)| {
            id.value == target.key
                && (at_cursor(response, &file.path, id.range)
                    || value
                        .get_scalar(member)
                        .is_some_and(|v| at_cursor(response, &file.path, v.range)))
        })
    {
        refuse(
            response,
            Status::Ambiguous,
            "Choose a declared Registry Notifications template version.",
        );
        return Ok(());
    }
    let mut facts = Vec::new();
    for (id, value) in rows {
        let Some(v) = value.get_scalar(member) else {
            continue;
        };
        if LocalId::new(&id.value).is_err()
            || !version(product, &v.value)
            || !row_matches(product, response, &file.path, id, value, v)
            || (family
                && !at_cursor(response, &file.path, id.range)
                && !at_cursor(response, &file.path, v.range))
        {
            continue;
        }
        let mut fact = json!({
            "kind":"native-declaration","product":product,"project":file.path,
            "key":id.value,"version":v.value,"range":v.range,"member":member
        });
        if product == "notifications" {
            if let Some(channel) = channel(snapshot, &file.path, &id.value, &v.value) {
                fact["channel"] = json!(channel);
            }
        } else if product == "document-generation" {
            fact["mediaType"] = json!("application/pdf");
        }
        facts.push(fact);
    }
    response.facts.extend(facts);
    Ok(())
}
