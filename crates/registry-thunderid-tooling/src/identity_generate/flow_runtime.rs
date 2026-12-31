// SPDX-License-Identifier: Apache-2.0
//! Copy the two page settings without resolving the office's runtime expressions.
use super::*;
use registry_platform_config::{
    contains_environment_expression, RuntimeConfigLoader, RuntimeEnvelope, SecretReference,
};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, LocalId, Reader};

fn invalid() -> ToolingError {
    ToolingError::IdentityRefused {
        code: "identity.deployment.flow-runtime",
        location: "--flow-runtime-config".into(),
        message: "Pass a readable Flow runtime file. Check authentication and the clients mapping.",
    }
}

pub(super) fn read(path: &Path) -> Result<Value, ToolingError> {
    const FLOW: RuntimeEnvelope = RuntimeEnvelope {
        api_version: "id.registrystack.org/formats/flow/runtime/v1alpha1",
        kind: "FlowRuntimeConfig",
    };
    const FORMAT: FormatSpec<'static> = FormatSpec {
        kind: FLOW.kind,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(FLOW.api_version)],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    let bytes = RuntimeConfigLoader::new_without_posture(FLOW)
        .read_file(&std::path::absolute(path).map_err(|_runtime_path_error| invalid())?)
        .map_err(|_runtime_file_error| invalid())?;
    let document = Reader::new("Flow runtime")
        .read(&bytes, &Expect::one(&FORMAT))
        .map_err(|_may_quote_runtime_input| invalid())?;
    Ok(document.to_json_value())
}

fn public_uri(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| {
        text.len() <= 256
            && !text.contains(['?', '@'])
            && facts_file::valid_resource_uri(text)
            && ["https://", "http://", "urn:"]
                .iter()
                .any(|prefix| text.starts_with(prefix))
    })
}

// Never render an input object, arbitrary key or unrecognised value in diagnostics.
fn public(field: &str, value: &Value) -> String {
    if let Some(flag) = value.as_bool() {
        return flag.to_string();
    }
    let text = value.as_str().unwrap_or_default();
    let allowed = match field {
        "issuer" | "audience" | "trustDomain" => public_uri(value).is_some(),
        "documentRef" => SecretReference::parse(text).is_ok(),
        "role" => LocalId::new(text).is_ok(),
        "actorKind" => matches!(text, "human" | "agent" | "service"),
        "type" => matches!(text, "static" | "remote"),
        _ => [
            "start",
            "read-own",
            "read-result",
            "read-all",
            "withdraw",
            "reconcile",
            "cancel",
            "wake",
        ]
        .contains(&text),
    };
    if allowed {
        text.into()
    } else {
        "[hidden]".into()
    }
}

fn compare(field: &str, given: &Value, required: &Value) -> Result<(), ToolingError> {
    if given == required {
        return Ok(());
    }
    let conflict = |field: &str, given: String, required: String| ToolingError::FlowConflict {
        field: field.into(),
        given,
        required,
    };
    if let (Some(left), Some(right)) = (given.as_object(), required.as_object()) {
        for (key, value) in left {
            if let Some(expected) = right.get(key) {
                compare(key, value, expected)?;
            } else {
                let name = match key.as_str() {
                    "role" | "mayNamePerson" => key.as_str(),
                    _ => field,
                };
                return Err(conflict(name, public(name, value), "no such entry".into()));
            }
        }
        if let Some((key, value)) = right.iter().find(|(k, _)| !left.contains_key(*k)) {
            return Err(conflict(key, "absent".into(), public(key, value)));
        }
    }
    Err(conflict(
        field,
        public(field, given),
        public(field, required),
    ))
}

pub(super) fn complete(
    mut input: Value,
    access: &Value,
    issuer: &Value,
    audience: &str,
    checks: &mut Vec<String>,
) -> Result<Value, ToolingError> {
    let auth = &input["authentication"];
    // Only Flow can resolve these in its deployment environment. Never echo
    // the expression or its fallback, or substitute the generator's values.
    for (field, expected) in [("issuer", issuer), ("audience", &json!(audience))] {
        if auth[field]
            .as_str()
            .is_some_and(contains_environment_expression)
        {
            checks.push(match public_uri(expected) {
                Some(value) => format!("Check that authentication.{field} in Flow is {value}."),
                None => format!("Check that authentication.{field} in Flow matches Session."),
            });
        } else {
            compare(field, &auth[field], expected)?;
        }
    }
    for path in ["/actorKind", "/clientActorKinds/flow-pages"] {
        if let Some(kind) = auth.pointer(path) {
            compare("actorKind", kind, &json!("service"))?;
        }
    }
    if input.get("clients").is_none() {
        input["clients"] = json!({});
    }
    for (block, field) in [
        ("clients", flow_pages::CLIENT),
        ("authentication", "callContext"),
    ] {
        let target = input[block].as_object_mut().ok_or_else(invalid)?;
        let wanted = &access[block][field];
        if let Some(given) = target.get(field) {
            compare(field, given, wanted)?;
        } else {
            target.insert(field.into(), wanted.clone());
        }
    }
    Ok(input)
}
