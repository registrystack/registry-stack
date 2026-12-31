// SPDX-License-Identifier: Apache-2.0
//! Copy the two page settings without resolving the office's runtime expressions.
use super::*;
use registry_platform_config::{
    contains_environment_expression, deciding_diagnostic, RuntimeConfigLoader, RuntimeEnvelope,
    SecretReference,
};
use registry_platform_yaml::{
    ApiVersion, EnvelopeRule, Expect, FormatSpec, LocalId, Reader, Report,
};

const CONTENT: &str = "identity.deployment.flow-runtime";

fn bad_path() -> ToolingError {
    ToolingError::IdentityRefused {
        code: "identity.deployment.flow-runtime-path",
        location: "--flow-runtime-config".into(),
        message: "Give the path to the Flow runtime file without . or .. components.",
    }
}

fn invalid_content(diagnostic: Diagnostic) -> ToolingError {
    let mut report = Report::new(vec![diagnostic]);
    report.set_files_checked(1);
    ToolingError::FileRefused {
        what: "the Flow runtime file (--flow-runtime-config)",
        fix: "Correct the file at the reported position.",
        report: Box::new(report),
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
    let absolute = std::path::absolute(path).map_err(|_runtime_path_error| bad_path())?;
    let bytes = RuntimeConfigLoader::new_without_posture(FLOW)
        .read_file(&absolute)
        .map_err(|error| {
            if error.deciding_diagnostic().code == "platform.runtime-config.path" {
                return bad_path();
            }
            ToolingError::IdentityRefused {
                code: "identity.deployment.flow-runtime-unreadable",
                location: "--flow-runtime-config".into(),
                message:
                    "Check that the Flow runtime file exists, is readable and uses no symlinks.",
            }
        })?;
    let document = Reader::new(path.display().to_string())
        .read(&bytes, &Expect::one(&FORMAT))
        .map_err(|report| {
            // Only the position is safe to copy. Even a pointer can contain an input key.
            let (line, column) = deciding_diagnostic(report.diagnostics())
                .and_then(|d| d.source.as_ref())
                .and_then(|source| source.line.zip(source.column))
                .unwrap_or((1, 1));
            let mut diagnostic = Diagnostic::error(
                CONTENT,
                "",
                "Invalid Flow runtime content.",
                "Check the YAML, apiVersion and kind.",
            );
            diagnostic.source = Some(registry_platform_yaml::Source {
                file: path.display().to_string(),
                line: Some(line),
                column: Some(column),
            });
            invalid_content(diagnostic)
        })?;
    let input = document.to_json_value();
    for block in ["authentication", "clients"] {
        let value = input.get(block);
        if value.is_none() && block == "clients" {
            continue;
        }
        if !value.is_some_and(Value::is_object) {
            let pointer = format!("/{block}");
            return Err(invalid_content(document.diagnostic_at_value(
                Severity::Error,
                CONTENT,
                if value.is_some() { &pointer } else { "" },
                "Expected a mapping.",
                "Supply authentication and write each settings block as key and value pairs.",
            )));
        }
    }
    for field in ["issuer", "audience"] {
        let value = input["authentication"].get(field);
        if !value.is_some_and(Value::is_string) {
            let pointer = format!("/authentication/{field}");
            return Err(invalid_content(document.diagnostic_at_value(
                Severity::Error,
                CONTENT,
                if value.is_some() {
                    &pointer
                } else {
                    "/authentication"
                },
                "Expected text.",
                "Supply issuer and audience as strings in authentication.",
            )));
        }
    }
    Ok(input)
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
        let target = input[block]
            .as_object_mut()
            .ok_or(ToolingError::InvalidState {
                reason: "the Flow runtime copy needs authentication and clients mappings",
            })?;
        let wanted = &access[block][field];
        if let Some(given) = target.get(field) {
            compare(field, given, wanted)?;
        } else {
            target.insert(field.into(), wanted.clone());
        }
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "apiVersion: id.registrystack.org/formats/flow/runtime/v1alpha1\nkind: FlowRuntimeConfig\n";

    #[test]
    fn a_bad_runtime_path_differs_from_a_file_that_cannot_be_read() {
        let root = tempfile::tempdir().unwrap();
        for path in [Path::new(""), Path::new("../runtime.yaml")] {
            let error = read(path).unwrap_err().to_string();
            assert!(
                error.contains("flow-runtime-path") && error.contains("--flow-runtime-config"),
                "{error}"
            );
        }
        for path in [root.path().to_owned(), root.path().join("missing.yaml")] {
            let error = read(&path).unwrap_err().to_string();
            assert!(
                error.contains("flow-runtime-unreadable")
                    && error.contains("--flow-runtime-config"),
                "{error}"
            );
        }
    }

    #[test]
    fn the_reader_places_invalid_content_without_copying_a_key_or_value() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("runtime.yaml");
        for (text, line, column) in [
            (HEADER.replace("FlowRuntimeConfig", "private-marker"), 2, 7),
            (
                format!("{HEADER}private-marker: 1\nprivate-marker: 2\n"),
                4,
                1,
            ),
            (format!("{HEADER}authentication: private-marker\n"), 3, 17),
            (format!("{HEADER}clients: {{}}\n"), 1, 1),
            (format!("{HEADER}authentication: {{}}\n"), 3, 17),
            (
                format!("{HEADER}authentication:\n  issuer: [private-marker]\n"),
                4,
                11,
            ),
            (
                format!("{HEADER}authentication:\n  issuer: urn:example\n  audience: false\n"),
                5,
                13,
            ),
            (
                format!("{HEADER}authentication: {{}}\nclients: private-marker\n"),
                4,
                10,
            ),
        ] {
            fs::write(&path, text).unwrap();
            let error = read(&path).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("private-marker"));
            let report = error.report().unwrap();
            let source = report.diagnostics()[0].source.as_ref().unwrap();
            assert_eq!(source.file, path.display().to_string());
            assert_eq!((source.line, source.column), (Some(line), Some(column)));
            assert!(error
                .to_string()
                .contains(&format!("runtime.yaml:{line}:{column}")));
        }
    }

    #[test]
    fn the_runtime_copy_keeps_expressions_and_accepts_an_absent_clients_block() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("runtime.yaml");
        fs::write(&path, format!("{HEADER}authentication:\n  issuer: '${{OFFICE_ISSUER}}'\n  audience: urn:example:flow\n")).unwrap();
        let input = read(&path).unwrap();
        let access = json!({"clients":{"flow-pages":{"pageCalls":true}},"authentication":{"callContext":{}}});
        let mut checks = vec![];
        let copy = complete(
            input,
            &access,
            &json!("https://issuer.example"),
            "urn:example:flow",
            &mut checks,
        )
        .unwrap();
        assert_eq!(copy["authentication"]["issuer"], "${OFFICE_ISSUER}");
        assert_eq!(copy["clients"], access["clients"]);
        assert_eq!(checks.len(), 1);
    }
}
