//! Offline inspection uses the normalized project model and compiler.
use anyhow::Result;
use registry_platform_yaml::{Diagnostic, Report};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io, path::Path};
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) report: Value,
    pub(crate) diagnostics: Report,
}
pub(crate) fn target_explicit_settings(
    path: &Path,
) -> Result<Vec<registry_cli_report::ExplicitSettingLine>> {
    use registry_evidence_authoring::target::TARGET;
    use registry_platform_config::{
        collect_posture_settings, deserialize_issuer_endpoint, AccessTokenType, AllowedClients,
        ClientActorKinds, IssuerActorKind, ScopeClaimName, Stated,
    };
    use registry_platform_yaml::{escape_pointer_segment, Expect, Reader, Url};

    #[derive(serde::Deserialize)]
    struct TargetIssuerEndpoint(
        #[serde(deserialize_with = "deserialize_issuer_endpoint")]
        #[allow(dead_code)]
        Url,
    );

    const ISSUERS: &str = "/authentication/oidc/issuers";
    let path = crate::target::target_path(path);
    let bytes = crate::authored::read_authored_file(&path, "EvidenceTarget")?;
    let file = path.to_string_lossy();
    let document = Reader::new(file.as_ref()).read(&bytes, &Expect::one(&TARGET))?;
    let projection = document.to_json_value();
    let mut defaults = Vec::new();
    let (_, settings) = collect_posture_settings(|| {
        if let Some(issuers) = projection.pointer(ISSUERS).and_then(Value::as_object) {
            for (id, entry) in issuers {
                let Some(entry) = entry.as_object() else {
                    continue;
                };
                let pointer = format!("{ISSUERS}/{}", escape_pointer_segment(id));
                let _ = document.decode_at::<TargetIssuerEndpoint>(&format!("{pointer}/issuer"));
                let _ = document
                    .decode_at::<TargetIssuerEndpoint>(&format!("{pointer}/jwksSource/uri"));
                let clients_pointer = format!("{pointer}/allowedClients");
                if entry.get("allowedClients").is_none() {
                    let position = document.span_of(&pointer).map(|span| span.start);
                    defaults.push(registry_cli_report::ExplicitSettingLine {
                        code: "platform.posture.unrestricted-clients".to_owned(),
                        file: Some(file.to_string()),
                        pointer: Some(clients_pointer),
                        line: position.map(|position| position.line),
                        column: position.map(|position| position.column),
                        summary: "This issuer entry admits a token from every client this issuer signs for"
                            .to_owned(),
                    });
                } else {
                    let _ = document.decode_at::<AllowedClients>(&clients_pointer);
                }
                let _ = document
                    .decode_at::<Stated<AccessTokenType>>(&format!("{pointer}/accessTokenType"));
                let _ =
                    document.decode_at::<Stated<ScopeClaimName>>(&format!("{pointer}/scopeClaim"));
                let _ =
                    document.decode_at::<Stated<IssuerActorKind>>(&format!("{pointer}/actorKind"));
                let _ = document
                    .decode_at::<Stated<ClientActorKinds>>(&format!("{pointer}/clientActorKinds"));
            }
        }
    });
    Ok(settings
        .explicit
        .iter()
        .map(|setting| registry_cli_report::ExplicitSettingLine::from_found(setting, Some(&file)))
        .chain(defaults)
        .collect())
}

pub(crate) fn check(
    project: &Path,
    target: Option<&Path>,
    production: bool,
    deny_warnings: bool,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<Checked> {
    let target_path = target.map(crate::target::target_path);
    let target = target_path.as_deref();
    let assurance_refusal = if production {
        let path = target.ok_or_else(|| {
            anyhow::anyhow!("deployment closure requires an explicit EvidenceTarget")
        })?;
        let bytes = crate::authored::read_authored_file(path, "EvidenceTarget")?;
        let target_model =
            registry_evidence_authoring::target::read_target(&path.to_string_lossy(), &bytes)?
                .value;
        (!matches!(
            target_model.assurance_profile,
            Some(
                registry_evidence_authoring::target::TargetAssuranceProfile::Production
                    | registry_evidence_authoring::target::TargetAssuranceProfile::EvidenceGrade
            )
        ))
        .then(|| crate::build::TargetDocumentDiagnostic {
            code: "evidence.target.production-assurance-required",
            path: format!("{}:/assuranceProfile", path.display()),
            message: "deployment closure requires production or evidence-grade target assurance"
                .to_owned(),
        })
    } else {
        None
    };
    let inspected_target = if assurance_refusal.is_some() {
        None
    } else {
        target
    };
    let mut checked = match crate::normalized::inspect(project, inspected_target, "check") {
        Ok(checked) => checked,
        Err(error) => {
            let Some(report) = error.downcast_ref::<Report>() else {
                return Err(error);
            };
            let mut report = report.clone();
            registry_platform_config::apply_check_acceptances(project, &mut report);
            if let Some(refusal) = &assurance_refusal {
                report.push(target_document_diagnostic(refusal));
            }
            return Err(report.into());
        }
    };
    registry_platform_config::apply_check_acceptances(project, &mut checked.diagnostics);
    if let Some(refusal) = &assurance_refusal {
        checked
            .diagnostics
            .push(target_document_diagnostic(refusal));
    }
    checked.report["diagnostics"] = checked.diagnostics.to_json_value();
    if checked.diagnostics.has_errors() {
        return Err(checked.diagnostics.into());
    }
    let target_check = (|| -> Result<()> {
        if let Some(path) = target {
            let bytes = crate::authored::read_authored_file(path, "EvidenceTarget")?;
            let target_model =
                registry_evidence_authoring::target::read_target(&path.to_string_lossy(), &bytes)?
                    .value;
            let root = crate::normalized::target_directory(path);
            let key = target_model.signer.public_jwk_file();
            if std::fs::symlink_metadata(root.join(key)).is_ok() {
                crate::normalized::safe_asset(root, key)?;
                let evidence = crate::evidence_binary::resolve_matching(None)?;
                let documents = crate::build::read_target_documents(path)?;
                let stage = tempfile::Builder::new()
                    .prefix("evidencectl-check-")
                    .tempdir()?;
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(stage.path(), std::fs::Permissions::from_mode(0o700))?;
                let stage_root = stage.path().canonicalize()?;
                let result = (|| {
                    let compiled = crate::build::compile_with_target(
                        project,
                        &documents,
                        &stage_root,
                        &evidence,
                        None,
                    )?;
                    crate::build::reject_review_markers(&compiled.bundle_path)?;
                    crate::build::check_compiled_bundle(
                        &evidence,
                        &compiled.bundle_path,
                        &compiled.runtime_path,
                        Some(path),
                        project,
                        &compiled.fixture_paths,
                        declared,
                    )
                })();
                crate::build::make_tree_removable(stage.path())?;
                let result = result?;
                checked.diagnostics.extend(Report::new(result.diagnostics));
                checked.report["diagnostics"] = checked.diagnostics.to_json_value();
                checked.report["proof"] = json!("compiled-target");
                checked.report["packageDigest"] = json!(result.package_digest);
                checked.report["definitionRevisions"] = json!(result.requirements.iter().map(|definition| json!({"requirement":definition.id,"configurationRevision":definition.configuration_revision})).collect::<Vec<_>>());
            } else if production {
                return Err(crate::build::TargetDocumentDiagnostic {
                    code: "evidence.target.signing-key-missing",
                    path: format!("{}:/signer/publicJwkFile", path.display()),
                    message: "the production target's governed public signing key is missing"
                        .to_owned(),
                }
                .into());
            } else {
                checked.diagnostics.extend(uncompiled_target_posture(
                    path,
                    &bytes,
                    target_model.assurance_profile,
                    declared,
                ));
                checked.report["diagnostics"] = checked.diagnostics.to_json_value();
                checked.report["deploymentInputs"] =
                    json!({"complete":false,"missing":["signer.publicJwkFile"]});
            }
        }
        Ok(())
    })();
    if let Err(error) = target_check {
        return Err(merge_target_refusal(checked.diagnostics, error));
    }
    if checked.diagnostics.has_errors() || refuses_warnings(&checked.diagnostics, deny_warnings) {
        return Err(checked.diagnostics.into());
    }
    Ok(checked)
}

static LOCAL_ASSURANCE: registry_platform_config::DevelopmentSetting =
    registry_platform_config::DevelopmentSetting {
        code: "evidence.posture.local-assurance",
        key: "assuranceProfile",
        summary: "Local assurance permits locally held signing keys",
        production: "Build a production or evidence-grade package with a Transit signer.",
    };

fn uncompiled_target_posture(
    path: &Path,
    bytes: &[u8],
    profile: Option<registry_evidence_authoring::target::TargetAssuranceProfile>,
    declared: registry_platform_config::DeclaredPosture,
) -> Report {
    use registry_evidence_authoring::target::{TargetAssuranceProfile, TARGET};
    use registry_platform_config::{
        collect_posture_settings, FoundSetting, Gated, InsecureHttp, Posture, PostureReport,
        SettingOrigin,
    };
    use registry_platform_yaml::{escape_pointer_segment, Expect, Reader};

    const ISSUERS: &str = "/authentication/oidc/issuers";
    let mut posture = PostureReport::new(declared);
    let mut diagnostics = Vec::new();

    match profile {
        Some(TargetAssuranceProfile::Local) | None => {
            posture.record(FoundSetting {
                setting: &LOCAL_ASSURANCE,
                pointer: Some("/assuranceProfile".to_owned()),
                position: None,
                origin: SettingOrigin::Package,
            });
        }
        Some(TargetAssuranceProfile::Production | TargetAssuranceProfile::EvidenceGrade)
            if declared.posture == Posture::Development =>
        {
            let mut diagnostic = Diagnostic::error(
                "evidence.posture.assurance-profile-conflict",
                "/assuranceProfile",
                "a development process requires a package built with assuranceProfile: local",
                "Build the package with assuranceProfile: local for development, or run the current package in production.",
            );
            diagnostic.source = Some(registry_platform_yaml::Source {
                file: path.display().to_string(),
                line: None,
                column: None,
            });
            diagnostics.push(diagnostic);
        }
        _ => {}
    }

    let file = path.to_string_lossy();
    if let Ok(document) = Reader::new(file.as_ref()).read(bytes, &Expect::one(&TARGET)) {
        let projection = document.to_json_value();
        let (_, settings) = collect_posture_settings(|| {
            if let Some(issuers) = projection.pointer(ISSUERS).and_then(Value::as_object) {
                for id in issuers.keys() {
                    let pointer =
                        format!("{ISSUERS}/{}/allowInsecureHttp", escape_pointer_segment(id));
                    let _ = document.decode_at::<Gated<InsecureHttp>>(&pointer);
                }
            }
        });
        for found in settings.development {
            posture.record(FoundSetting {
                origin: SettingOrigin::Package,
                ..found
            });
        }
    }

    diagnostics.extend(posture.diagnostics(path));
    Report::new(diagnostics)
}

fn merge_target_refusal(mut diagnostics: Report, error: anyhow::Error) -> anyhow::Error {
    if let Some(report) = crate::authored::report_in(&error) {
        diagnostics.extend(report.clone());
        return diagnostics.into();
    }
    if let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::build::TargetDocumentDiagnostic>())
    {
        diagnostics.push(target_document_diagnostic(refusal));
        return diagnostics.into();
    }
    if let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::authoring::AuthoredDiagnostic>())
    {
        let mut diagnostic = crate::authored::compiler_diagnostic(refusal);
        diagnostic.artifact = Some("deployment-target".to_owned());
        diagnostics.push(diagnostic);
        return diagnostics.into();
    }
    error
}

fn target_document_diagnostic(refusal: &crate::build::TargetDocumentDiagnostic) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(
        refusal.code,
        &refusal.path,
        &refusal.message,
        "Correct the selected project or target artifact and rerun check.",
    );
    diagnostic.artifact = Some("deployment-target".to_owned());
    diagnostic
}

pub(crate) fn refuses_warnings(diagnostics: &Report, deny_warnings: bool) -> bool {
    deny_warnings && registry_platform_config::has_denied_warnings(diagnostics.diagnostics())
}
pub(crate) fn explain(project: &Path, target: Option<&Path>) -> Result<Checked> {
    crate::normalized::inspect(project, target, "explain")
}
pub(crate) fn refused_check_report(project: &Path, target: Option<&Path>, found: &Report) -> Value {
    refused("check", project, target, found)
}
pub(crate) fn refused_explain_report(
    project: &Path,
    target: Option<&Path>,
    found: &Report,
) -> Value {
    refused("explain", project, target, found)
}
fn refused(command: &str, project: &Path, target: Option<&Path>, found: &Report) -> Value {
    let status = if found
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.artifact.as_deref() == Some("deployment-target"))
    {
        "domain-refusal"
    } else {
        "refused"
    };
    crate::report::refused(
        command,
        status,
        json!({"project":project,"target":target,"proof":"authoring","diagnostics":found.to_json_value(),"projectPresentation":null,"lookups":{},"capabilityCeilings":null,"assertionDefinitions":[],"sources":[],"derivations":[],"authority":null,"offline":true,"networkAccess":false,"secretResolution":false,"fixtureExecution":false}),
    )
}

fn object_keys(value: &Value) -> String {
    let mut keys = value
        .as_object()
        .into_iter()
        .flat_map(|object| object.keys())
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    if keys.is_empty() {
        "none".to_owned()
    } else {
        keys.join(", ")
    }
}

fn typed_object_properties(schema: &Value) -> String {
    let Some(properties) = schema["properties"].as_object() else {
        return "none".to_owned();
    };
    let mut properties = properties.iter().collect::<Vec<_>>();
    properties.sort_unstable_by(|left, right| left.0.cmp(right.0));
    properties
        .into_iter()
        .map(|(name, schema)| match schema["type"].as_str() {
            Some(schema_type) => format!("{name} ({schema_type})"),
            None => name.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn source_inputs(inputs: &Value) -> String {
    let Some(inputs) = inputs.as_object() else {
        return "none".to_owned();
    };
    let mut inputs = inputs.iter().collect::<Vec<_>>();
    inputs.sort_unstable_by(|left, right| left.0.cmp(right.0));
    inputs
        .into_iter()
        .map(|(name, binding)| {
            let selector = &binding["selector"];
            match (
                selector["role"].as_str(),
                selector["profile"].as_str(),
                selector["field"].as_str(),
            ) {
                (Some(role), Some(profile), Some(field)) => {
                    format!("{name} <- selector {role}@{profile}.{field}")
                }
                _ => name.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_source(source: &Value, out: &mut dyn io::Write) -> io::Result<()> {
    let id = source["id"].as_str().unwrap_or("unknown");
    let pack = source["pack"]["id"].as_str().unwrap_or("unknown");
    let version = source["pack"]["version"].as_str().unwrap_or("unknown");
    let route = source["route"].as_str().unwrap_or("unknown");
    write!(out, "    Source {id}: pack {pack}@{version}; route {route}")?;
    if let Some(connection) = source["connection"].as_str() {
        writeln!(out, "; connection {connection}")?;
    } else {
        writeln!(out, "; no named connection")?;
    }
    writeln!(
        out,
        "      Posture: {}",
        source["acquisitionPosture"].as_str().unwrap_or("unknown")
    )?;
    if let Some(projection) = source.get("projection").filter(|value| value.is_object()) {
        writeln!(
            out,
            "      Projection: {}::{}; schema {}; digest {}",
            projection["source"].as_str().unwrap_or("unknown"),
            projection["entrypoint"].as_str().unwrap_or("unknown"),
            projection["schema"].as_str().unwrap_or("unknown"),
            projection["digest"].as_str().unwrap_or("unknown")
        )?;
        if let Some(mapping) = projection.get("mapping").filter(|pin| pin.is_object()) {
            writeln!(
                out,
                "      Reviewed mapping {} ({})",
                mapping["file"].as_str().unwrap_or("unknown"),
                mapping["digest"].as_str().unwrap_or("unknown")
            )?;
        }
    }
    writeln!(out, "      Inputs: {}", source_inputs(&source["inputs"]))?;
    writeln!(
        out,
        "      Facts: {}",
        typed_object_properties(&source["facts"])
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn render_human(
    report: &Value,
    diagnostics: &Report,
    out: &mut dyn io::Write,
) -> io::Result<()> {
    render_human_with_settings(report, diagnostics, &[], out)
}

pub(crate) fn render_human_with_settings(
    report: &Value,
    diagnostics: &Report,
    explicit_settings: &[registry_cli_report::ExplicitSettingLine],
    out: &mut dyn io::Write,
) -> io::Result<()> {
    writeln!(
        out,
        "Evidence project {}: {}",
        report["command"].as_str().unwrap_or("check"),
        report["status"].as_str().unwrap_or("unknown")
    )?;
    writeln!(
        out,
        "Project: {}",
        report["project"].as_str().unwrap_or(".")
    )?;
    if let Some(target) = report["target"].as_str() {
        writeln!(out, "Target: {target}")?;
    }
    crate::source_import::write_reviews(report, out)?;
    if report["deploymentInputs"]["complete"] == false {
        let missing = report["deploymentInputs"]["missing"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "Deployment inputs missing: {missing}; the compiled-target bundle check was skipped. Supply them and rerun check to prove the target."
        )?;
    }
    if report["command"] == "explain" {
        let mut referenced_sources = BTreeSet::new();
        for definition in report["assertionDefinitions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            writeln!(
                out,
                "Definition {}: {}",
                definition["id"].as_str().unwrap_or("unknown"),
                definition["requirement"].as_str().unwrap_or("unknown")
            )?;
            let acquisition = &definition["acquisition"];
            let source_id = acquisition["source"].as_str().unwrap_or("unknown");
            writeln!(out, "  Acquisition: Source {source_id}")?;
            referenced_sources.insert(source_id.to_owned());
            if let Some(source) = report["sources"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|source| source["id"].as_str() == Some(source_id))
            {
                render_source(source, out)?;
            } else {
                writeln!(out, "    Source {source_id}: unresolved")?;
            }
            writeln!(
                out,
                "  Derivation: {}",
                definition["derive"]["derivation"]
                    .as_str()
                    .unwrap_or("unknown")
            )?;
            writeln!(out, "  Outputs: {}", object_keys(&definition["outputs"]))?;
            writeln!(out, "  Grant ceiling: {}", definition["grantCeiling"])?;
        }
        let unreferenced_sources = report["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|source| {
                source["id"]
                    .as_str()
                    .is_some_and(|id| !referenced_sources.contains(id))
            })
            .collect::<Vec<_>>();
        if !unreferenced_sources.is_empty() {
            writeln!(out, "Sources not referenced by definitions:")?;
            for source in unreferenced_sources {
                render_source(source, out)?;
            }
        }
        for function in report["derivations"].as_array().into_iter().flatten() {
            writeln!(
                out,
                "Derivation {} ({}): {}",
                function["id"].as_str().unwrap_or("unknown"),
                function["interface"].as_str().unwrap_or("unknown"),
                function["digest"].as_str().unwrap_or("unknown")
            )?;
            writeln!(
                out,
                "  Call sites: {}; typed bindings: {}; capabilities: {}",
                function["callSites"], function["bindings"], function["capabilities"]
            )?;
        }
        if !report["authority"].is_null() {
            writeln!(out, "Target authority: {}", report["authority"])?;
        }
    }
    for found in explicit_settings {
        writeln!(out, "{}", found.notice())?;
    }
    write!(out, "{}", diagnostics.render_human())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let destination = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                fs::copy(entry.path(), destination).unwrap();
            }
        }
    }
    #[test]
    fn explain_keeps_the_mapping_and_both_reads_for_the_same_source() {
        use registry_platform_config::sha256_uri;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/examples/linked-lookups"),
            root,
        );
        let project = root.join("evidence.yaml");
        let mut manifest =
            crate::authored::runtime_document("evidence.yaml", &fs::read(&project).unwrap())
                .unwrap();
        let model = json!({
            "apiVersion":registry_adapter_core::ADAPTER_MAPPING_API_VERSION, "kind":"AdapterMapping",
            "mapping":{"id":"district","target":"evidence","targetSchema":"district.json",
                "script":"district.rhai","entrypoint":"project_facts"},
            "assignments":[{"target":"code","from":"code"}]
        });
        let bytes = serde_json::to_vec(&model).unwrap();
        let parsed = serde_json::from_value(model).unwrap();
        let mut schema: Value = serde_json::from_slice(
            &fs::read(root.join("adapter-packs/districts/schemas/facts.json")).unwrap(),
        )
        .unwrap();
        schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        schema["$id"] = json!("https://registry.example/schemas/district/1.0.0");
        let script = registry_adapter_core::generate(
            &parsed,
            &schema,
            "district.mapping.yaml",
            &sha256_uri(&serde_json::to_vec(&parsed).unwrap()),
        )
        .unwrap();
        fs::write(root.join("district.mapping.yaml"), &bytes).unwrap();
        fs::write(root.join("district.json"), schema.to_string()).unwrap();
        fs::write(root.join("district.rhai"), script).unwrap();
        let pin = json!({"file":"district.mapping.yaml","digest":sha256_uri(&bytes)});
        manifest["sources"]["person-district"]["projection"] = json!({
            "source":"district.rhai","schema":"district.json","entrypoint":"project_facts",
            "mapping":pin
        });
        fs::write(project, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let report = crate::normalized::inspect(root, None, "explain")
            .unwrap()
            .report;
        let district = report["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["id"] == "person-district")
            .unwrap();
        assert_eq!(district["projection"]["mapping"], pin);
        let review = report["lookupReview"]
            .as_array()
            .unwrap()
            .iter()
            .find(|review| review["project"]["uses"][0]["definition"] == "residence-region")
            .unwrap();
        assert_eq!(
            review["project"]["reads"][1]["path"],
            "/districts/{{district-id}}"
        );
    }

    #[test]
    fn check_captures_only_the_declared_mapping_and_checks_generation_against_pack_tables() {
        use registry_platform_config::sha256_uri;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/examples/standalone"),
            root,
        );
        let project = root.join("evidence.yaml");
        let model = json!({
            "apiVersion":registry_adapter_core::ADAPTER_MAPPING_API_VERSION,"kind":"AdapterMapping",
            "mapping":{"id":"person","target":"evidence","targetSchema":"facts.json",
                "script":"facts.rhai","entrypoint":"project_facts"},
            "assignments":[
                {"target":"\"birth-date\"","from":"\"birth-date\""},
                {"target":"\"residence-region\"","from":"\"residence-region\"","codeMap":"regions"}
            ]
        });
        let model_bytes = serde_json::to_vec(&model).unwrap();
        let parsed = serde_json::from_value(model).unwrap();
        let mut schema: Value =
            serde_json::from_slice(&fs::read(root.join("schemas/person-facts.json")).unwrap())
                .unwrap();
        schema["properties"]["optionalCount"] = json!({"type":"integer","maximum":u64::MAX});
        let schema = serde_json::to_vec(&schema).unwrap();
        let script = registry_adapter_core::generate(
            &parsed,
            &serde_json::from_slice(&schema).unwrap(),
            "person.mapping.yaml",
            &sha256_uri(&serde_json::to_vec(&parsed).unwrap()),
        )
        .unwrap();
        fs::create_dir(root.join("review")).unwrap();
        fs::write(root.join("review/facts.json"), schema).unwrap();
        fs::write(root.join("review/facts.rhai"), &script).unwrap();
        fs::write(root.join("review/person.mapping.yaml"), &model_bytes).unwrap();
        fs::write(root.join("review/unselected.mapping.yaml"), "not a model").unwrap();
        let mut manifest =
            crate::authored::runtime_document("evidence.yaml", &fs::read(&project).unwrap())
                .unwrap();
        manifest["sources"]["person-record"]["projection"] = json!({
            "source":"review/facts.rhai","schema":"review/facts.json","entrypoint":"project_facts",
            "mapping":{"file":"review/person.mapping.yaml","digest":sha256_uri(&model_bytes)}
        });
        fs::write(project, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let inspect = || crate::normalized::inspect(root, None, "explain");
        assert!(inspect()
            .unwrap_err()
            .to_string()
            .contains("source-projection-mapping"));
        let pack = root.join("adapter-packs/synthetic-register/pack.yaml");
        let original = fs::read_to_string(&pack).unwrap();
        let tables = "codeMaps:\n  - id: regions\n    entries: {north: north, south: south}\n";
        fs::write(pack, format!("{original}\n{tables}")).unwrap();
        let checked = inspect().unwrap();
        let source = checked.report["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["id"] == "person-record")
            .unwrap();
        assert_eq!(
            source["projection"]["mapping"],
            manifest["sources"]["person-record"]["projection"]["mapping"]
        );
        let mut output = Vec::new();
        render_human(&checked.report, &checked.diagnostics, &mut output).unwrap();
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("review/person.mapping.yaml"));
        let compiled = crate::normalized::compile(root).unwrap().1;
        assert!(!compiled
            .artifacts
            .keys()
            .any(|path| path.contains("unselected")));
        fs::write(root.join("review/facts.rhai"), format!("{script}\n")).unwrap();
        assert!(inspect()
            .unwrap_err()
            .to_string()
            .contains("source-projection-mapping"));
    }

    #[test]
    fn reading_target_explicit_settings_returns_the_file_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing-target.yaml");
        let error = target_explicit_settings(&path).unwrap_err();
        assert!(error.to_string().contains("missing-target.yaml"));
    }

    #[test]
    fn local_assurance_setting_matches_runtime() {
        let runtime = &registry_evidence::bundle::LOCAL_ASSURANCE;
        assert_eq!(LOCAL_ASSURANCE.code, runtime.code);
        assert_eq!(LOCAL_ASSURANCE.key, runtime.key);
        assert_eq!(LOCAL_ASSURANCE.summary, runtime.summary);
        assert_eq!(LOCAL_ASSURANCE.production, runtime.production);
    }

    #[test]
    fn uncompiled_target_treats_omitted_assurance_as_local() {
        let path = Path::new("target.yaml");
        let production = uncompiled_target_posture(path, b"", None, crate::DEFAULT_POSTURE);
        assert!(production.has_errors());
        assert_eq!(production.diagnostics()[0].code, LOCAL_ASSURANCE.code);
        assert_eq!(production.diagnostics()[0].path, "/assuranceProfile");

        let development = uncompiled_target_posture(
            path,
            b"",
            None,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        );
        assert!(!development.has_errors());
        assert_eq!(development.warning_count(), 1);
        assert!(!refuses_warnings(&development, true));
    }

    #[test]
    fn production_requires_an_explicit_target() {
        assert!(check(
            Path::new("unused"),
            None,
            true,
            false,
            crate::DEFAULT_POSTURE
        )
        .is_err());
    }
    #[test]
    fn deny_warnings_refuses_a_reported_warning_but_not_a_clean_report() {
        let clean = Report::new(Vec::new());
        let warning = Report::new(vec![registry_platform_yaml::Diagnostic::warning(
            "evidence.test.warning",
            "/test",
            "the test warning was reported",
            "Correct the test input.",
        )]);
        assert!(!refuses_warnings(&clean, true));
        assert!(!refuses_warnings(&warning, false));
        assert!(refuses_warnings(&warning, true));
    }
    #[test]
    fn check_reports_duplicate_display_text_and_deny_warnings_refuses_it() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        let project_file = temporary.path().join("evidence.yaml");
        let authored = fs::read_to_string(&project_file).unwrap().replacen(
            "  person-record:\n",
            "  person-record:\n    label: Registry source\n",
            1,
        );
        let authored = authored.replacen(
            "  licence-record:\n",
            "  licence-record:\n    label: registry source\n",
            1,
        );
        fs::write(&project_file, authored).unwrap();

        let checked = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect("warnings do not normally refuse check");
        assert_eq!(checked.diagnostics.error_count(), 0);
        assert_eq!(checked.diagnostics.warning_count(), 1);
        assert_eq!(
            checked.diagnostics.diagnostics()[0].code,
            "evidence.project.duplicate-source-label"
        );
        assert_eq!(
            checked.report["diagnostics"][0]["path"],
            "/sources/person-record/label"
        );
        assert_eq!(
            checked.report["diagnostics"][0]["source"]["file"],
            project_file.to_str().unwrap()
        );

        let error = check(temporary.path(), None, false, true, crate::DEFAULT_POSTURE)
            .expect_err("--deny-warnings refuses the warning");
        let report = error
            .downcast_ref::<Report>()
            .expect("a structured warning report");
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 1);
        assert_eq!(
            report.diagnostics()[0].source.as_ref().unwrap().file,
            project_file.to_string_lossy()
        );

        fs::write(
            temporary.path().join("check-acceptances.yaml"),
            r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: evidence.project.duplicate-source-label
    scope:
      file: evidence.yaml
      path: /sources/person-record/label
    reason: These source labels are intentionally aligned for this reviewed project.
"#,
        )
        .unwrap();
        let accepted = check(temporary.path(), None, false, true, crate::DEFAULT_POSTURE)
            .expect("an accepted warning does not fail --deny-warnings");
        assert_eq!(accepted.diagnostics.error_count(), 0);
        assert_eq!(accepted.diagnostics.warning_count(), 0);
        assert_eq!(accepted.diagnostics.accepted_warning_count(), 1);
        assert_eq!(accepted.diagnostics.diagnostics().len(), 1);
        let warning = &accepted.diagnostics.diagnostics()[0];
        assert_eq!(warning.severity, registry_platform_yaml::Severity::Warning);
        assert_eq!(
            warning.scope.as_ref(),
            Some(&registry_platform_yaml::CheckScope {
                file: "evidence.yaml".to_owned(),
                path: "/sources/person-record/label".to_owned(),
            })
        );
        assert_eq!(
            warning.accepted_reason.as_deref(),
            Some("These source labels are intentionally aligned for this reviewed project.")
        );
        assert_eq!(
            accepted.report["diagnostics"][0]["acceptedReason"],
            "These source labels are intentionally aligned for this reviewed project."
        );
    }

    #[test]
    fn malformed_check_acceptances_refuse_the_evidence_project() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        fs::write(
            temporary.path().join("check-acceptances.yaml"),
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances: invalid\n",
        )
        .unwrap();

        let error = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect_err("a malformed acceptance file refuses the project");
        let report = error
            .downcast_ref::<Report>()
            .expect("malformed acceptances produce a structured diagnostic report");
        assert!(report.has_errors());
        assert!(report.diagnostics().iter().any(|diagnostic| {
            diagnostic
                .source
                .as_ref()
                .is_some_and(|source| source.file.ends_with("check-acceptances.yaml"))
        }));
    }
    #[test]
    fn check_preserves_duplicate_display_warning_when_function_compilation_fails() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        let project_file = temporary.path().join("evidence.yaml");
        let authored = fs::read_to_string(&project_file)
            .unwrap()
            .replacen(
                "  person-record:\n",
                "  person-record:\n    label: Registry source\n",
                1,
            )
            .replacen(
                "  licence-record:\n",
                "  licence-record:\n    label: registry source\n",
                1,
            );
        fs::write(&project_file, authored).unwrap();
        fs::write(
            temporary.path().join("functions/derive-adult-status.rhai"),
            "fn extract(",
        )
        .unwrap();

        let error = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect_err("the Function error refuses a project that also warns");
        let report = error
            .downcast_ref::<Report>()
            .expect("a structured mixed report");
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 1);

        let compilation = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.project.derivation-compile")
            .expect("the Function compilation error is retained");
        assert_eq!(compilation.path, "/derivations/derive-adult-status");
        let compilation_source = compilation.source.as_ref().expect("placed error");
        assert_eq!(compilation_source.file, project_file.to_string_lossy());
        assert_eq!(
            (compilation_source.line, compilation_source.column),
            (Some(16), Some(5))
        );

        let warning = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.project.duplicate-source-label")
            .expect("the duplicate display warning is retained");
        assert_eq!(warning.path, "/sources/person-record/label");
        let warning_source = warning.source.as_ref().expect("placed warning");
        assert_eq!(warning_source.file, project_file.to_string_lossy());
        assert!(warning_source.line.is_some());
        assert!(warning_source.column.is_some());

        fs::write(
            temporary.path().join("check-acceptances.yaml"),
            r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: evidence.project.duplicate-source-label
    scope:
      file: evidence.yaml
      path: /sources/person-record/label
    reason: These source labels are intentionally aligned for this reviewed project.
"#,
        )
        .unwrap();
        let error = check(temporary.path(), None, false, true, crate::DEFAULT_POSTURE)
            .expect_err("the Function error still refuses a project with an accepted warning");
        let report = error
            .downcast_ref::<Report>()
            .expect("the mixed refusal remains a structured report");
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.accepted_warning_count(), 1);
        let warning = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.project.duplicate-source-label")
            .expect("the accepted warning remains beside the error");
        assert_eq!(
            warning.accepted_reason.as_deref(),
            Some("These source labels are intentionally aligned for this reviewed project.")
        );
    }
    #[test]
    fn check_preserves_an_accepted_warning_with_target_refusals() {
        for (assurance, refusal_code) in [
            (None, "evidence.target.production-assurance-required"),
            (Some("production"), "evidence.target.signing-key-missing"),
        ] {
            let temporary = tempfile::tempdir().unwrap();
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/examples/standalone");
            copy_tree(&source, temporary.path());
            let project_file = temporary.path().join("evidence.yaml");
            let authored = fs::read_to_string(&project_file)
                .unwrap()
                .replacen(
                    "  person-record:\n",
                    "  person-record:\n    label: Registry source\n",
                    1,
                )
                .replacen(
                    "  licence-record:\n",
                    "  licence-record:\n    label: registry source\n",
                    1,
                );
            fs::write(&project_file, authored).unwrap();
            fs::write(
                temporary.path().join("check-acceptances.yaml"),
                r#"apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1
kind: PlatformCheckAcceptances
acceptances:
  - code: evidence.project.duplicate-source-label
    scope:
      file: evidence.yaml
      path: /sources/person-record/label
    reason: These source labels are intentionally aligned for this reviewed project.
"#,
            )
            .unwrap();
            if let Some(assurance) = assurance {
                let target_file = temporary.path().join("local-target.yaml");
                let authored = fs::read_to_string(&target_file).unwrap().replacen(
                    "project: standalone-evidence\n",
                    &format!("project: standalone-evidence\nassuranceProfile: {assurance}\n"),
                    1,
                );
                fs::write(target_file, authored).unwrap();
            } else {
                fs::remove_file(temporary.path().join("dev-authority.yaml")).unwrap();
            }

            let error = check(
                temporary.path(),
                Some(&temporary.path().join("local-target.yaml")),
                true,
                true,
                crate::DEFAULT_POSTURE,
            )
            .expect_err("the target refusal still refuses a project with an accepted warning");
            let report = error
                .downcast_ref::<Report>()
                .expect("the target refusal is merged into the project report");
            assert_eq!(report.error_count(), 1);
            assert_eq!(report.warning_count(), 0);
            assert_eq!(report.accepted_warning_count(), 1);
            assert!(report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == refusal_code));
            let warning = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == "evidence.project.duplicate-source-label")
                .expect("the accepted warning remains beside the target refusal");
            assert_eq!(
                warning.accepted_reason.as_deref(),
                Some("These source labels are intentionally aligned for this reviewed project.")
            );
        }
    }
    #[test]
    fn merge_target_refusal_preserves_an_authored_domain_diagnostic() {
        let mut warning = registry_platform_yaml::Diagnostic::warning(
            "evidence.test.warning",
            "/test",
            "the accepted warning",
            "Review the warning.",
        );
        warning.accepted_reason = Some("Reviewed for this project.".to_owned());
        let error = merge_target_refusal(
            Report::new(vec![warning]),
            crate::authoring::AuthoredDiagnostic {
                code: "evidence.target.publication-invalid".to_owned(),
                path: "target.yaml:/publication".to_owned(),
                message: "the publication is invalid".to_owned(),
            }
            .into(),
        );

        let report = error
            .downcast_ref::<Report>()
            .expect("the authored target refusal is merged into the report");
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.accepted_warning_count(), 1);
        let refusal = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.target.publication-invalid")
            .expect("the authored target refusal is retained");
        assert_eq!(refusal.path, "/publication");
        assert_eq!(
            refusal.source.as_ref().map(|source| source.file.as_str()),
            Some("target.yaml")
        );
        assert_eq!(refusal.artifact.as_deref(), Some("deployment-target"));
    }
    #[test]
    fn check_caps_project_warnings_with_a_function_compilation_error() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        let project_file = temporary.path().join("evidence.yaml");
        let authored = fs::read_to_string(&project_file).unwrap();
        let source_marker = "sources:\n";
        let mut repeated_functions = String::new();
        for index in 0..102 {
            repeated_functions.push_str(&format!(
                "  repeated-function-{index}:\n    label: Indistinguishable Function label\n    interface: assertion-derive/v1\n    source: functions/derive-licence-status.rhai\n"
            ));
        }
        repeated_functions.push_str(source_marker);
        let authored = authored.replacen(source_marker, &repeated_functions, 1);
        assert_ne!(authored, fs::read_to_string(&project_file).unwrap());
        fs::write(&project_file, authored).unwrap();
        let function_file = temporary.path().join("functions/derive-adult-status.rhai");
        fs::write(&function_file, "fn extract(").unwrap();

        let error = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect_err("the Function error refuses a project with excess warnings");
        let report = error
            .downcast_ref::<Report>()
            .expect("a bounded structured mixed report");
        assert_eq!(report.files_checked(), Some(1));
        assert_eq!(report.diagnostics().len(), 101);
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 100);
        assert_eq!(
            report.diagnostics()[0].code,
            "evidence.project.derivation-compile"
        );
        assert_eq!(
            report.diagnostics()[0].path,
            "/derivations/derive-adult-status"
        );
        assert_eq!(
            report.diagnostics()[0].source.as_ref().unwrap().file,
            project_file.to_string_lossy()
        );
        let overflow = report.diagnostics().last().unwrap();
        assert_eq!(overflow.code, "config.too-many-problems");
        assert_eq!(
            overflow.message,
            "2 more problems in this file are not shown"
        );

        let refused = refused_check_report(temporary.path(), None, report);
        let json = serde_json::to_string(&refused).unwrap();
        assert!(json.contains("evidence.project.derivation-compile"));
        assert!(json.contains("evidence.project.duplicate-derivation-label"));
        assert!(!json.contains("Indistinguishable Function label"));
        let mut human = Vec::new();
        render_human(&refused, report, &mut human).unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains("evidence.project.derivation-compile"));
        assert!(human.contains("evidence.project.duplicate-derivation-label"));
        assert!(!human.contains("Indistinguishable Function label"));
    }
    #[test]
    fn check_preserves_duplicate_display_warning_when_function_asset_is_missing() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        let project_file = temporary.path().join("evidence.yaml");
        let authored = fs::read_to_string(&project_file)
            .unwrap()
            .replacen(
                "  person-record:\n",
                "  person-record:\n    label: Registry source\n",
                1,
            )
            .replacen(
                "  licence-record:\n",
                "  licence-record:\n    label: registry source\n",
                1,
            );
        fs::write(&project_file, authored).unwrap();
        fs::remove_file(temporary.path().join("functions/derive-adult-status.rhai")).unwrap();

        let error = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect_err("the absent Function asset prevents inspection");
        let report = error
            .downcast_ref::<Report>()
            .expect("the asset refusal keeps a structured mixed report");
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 1);

        let asset = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.project.asset-path")
            .expect("the missing asset is refused");
        assert_eq!(asset.path, "/derivations/derive-adult-status/source");
        let asset_source = asset.source.as_ref().expect("placed asset refusal");
        assert_eq!(asset_source.file, project_file.to_string_lossy());
        assert_eq!(
            (asset_source.line, asset_source.column),
            (Some(17), Some(13))
        );

        let warning = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "evidence.project.duplicate-source-label")
            .expect("the duplicate display warning is retained");
        assert_eq!(warning.code, "evidence.project.duplicate-source-label");
        assert_eq!(warning.path, "/sources/person-record/label");
        let source = warning.source.as_ref().expect("placed warning");
        assert_eq!(source.file, project_file.to_string_lossy());
        assert!(source.line.is_some());
        assert!(source.column.is_some());

        let refused = refused_check_report(temporary.path(), None, report);
        assert_eq!(refused["diagnostics"].as_array().unwrap().len(), 2);
        let json = serde_json::to_string(&refused).unwrap();
        assert!(json.contains("evidence.project.asset-path"));
        assert!(json.contains("evidence.project.duplicate-source-label"));
        assert!(!json.contains("Registry source"));
        assert!(!json.contains("registry source"));

        let mut human = Vec::new();
        render_human(&refused, report, &mut human).unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains("evidence.project.asset-path"));
        assert!(human.contains("evidence.project.duplicate-source-label"));
        assert!(!human.contains("Registry source"));
        assert!(!human.contains("registry source"));
    }
    #[test]
    fn check_distinguishes_derivation_outside_snapshot_from_missing_file() {
        let temporary = tempfile::tempdir().unwrap();
        let project = temporary.path();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, project);
        check(project, None, false, false, crate::DEFAULT_POSTURE).unwrap();

        let file = project.join("evidence.yaml");
        let authored = fs::read_to_string(&file).unwrap();
        let original = "functions/derive-adult-status.rhai";
        let outside = "derive-adult-status.rhai";
        fs::rename(project.join(original), project.join(outside)).unwrap();

        for (reference, code, advice) in [
            (outside, "evidence.project.asset-layout", "functions/"),
            (original, "evidence.project.asset-path", "missing"),
        ] {
            fs::write(&file, authored.replacen(original, reference, 1)).unwrap();
            let error = check(project, None, false, false, crate::DEFAULT_POSTURE).unwrap_err();
            let report = error.downcast_ref::<Report>().unwrap();
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(diagnostic.code, code, "{}", report.render_human());
            assert_eq!(diagnostic.path, "/derivations/derive-adult-status/source");
            assert_eq!(
                diagnostic.source.as_ref().unwrap().file,
                file.to_string_lossy()
            );
            assert!(
                report.render_human().contains(advice),
                "{}",
                report.render_human()
            );
        }
    }
    #[test]
    fn check_reports_project_reader_errors_at_the_authored_file() {
        let temporary = tempfile::tempdir().unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/standalone");
        copy_tree(&source, temporary.path());
        let project_file = temporary.path().join("evidence.yaml");
        let authored = fs::read_to_string(&project_file).unwrap().replacen(
            "id: standalone-evidence",
            "id: false",
            1,
        );
        fs::write(&project_file, authored).unwrap();

        let error = check(temporary.path(), None, false, false, crate::DEFAULT_POSTURE)
            .expect_err("the malformed project is refused");
        let report = error
            .downcast_ref::<Report>()
            .expect("a structured reader report");
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.expected-string")
            .expect("the malformed id is diagnosed");
        assert_eq!(
            diagnostic.source.as_ref().unwrap().file,
            project_file.to_string_lossy()
        );
    }
    #[test]
    fn explain_renders_the_ordered_source_to_output_flow_without_private_values() {
        let report = json!({
            "command":"explain",
            "status":"complete",
            "project":"example",
            "assertionDefinitions":[
                {
                    "id":"eligible",
                    "requirement":"urn:example:eligible",
                    "acquisition":{"source":"records-search"},
                    "derive":{"derivation":"derive-eligible"},
                    "outputs":{"eligible":{"type":"boolean"},"reason":{"type":"string"}},
                    "grantCeiling":{"authorities":["organizational"]}
                },
                {
                    "id":"income",
                    "requirement":"urn:example:income",
                    "acquisition":{"source":"income-record"},
                    "derive":{"derivation":"derive-income"},
                    "outputs":{"income":{"type":"integer"}},
                    "grantCeiling":{"authorities":["organizational"]}
                },
                {
                    "id":"residence",
                    "requirement":"urn:example:residence",
                    "acquisition":{"source":"residence-record"},
                    "derive":{"derivation":"derive-residence"},
                    "outputs":{"resident":{"type":"boolean"}},
                    "grantCeiling":{"authorities":["organizational"]}
                }
            ],
            "sources":[
                {
                    "id":"income-record",
                    "pack":{"id":"benefits-register","version":"1"},
                    "route":"income-record",
                    "connection":"benefits-api",
                    "inputs":{"recordId":{"selector":{"role":"subject","profile":"record-by-id","field":"record-id"}}},
                    "acquisitionPosture":"record-transformed",
                    "facts":{"type":"object","properties":{"income":{"type":"integer","const":"PRIVATE-SOURCE-CANARY"}}}
                },
                {
                    "id":"records-search",
                    "pack":{"id":"records-register","version":"2"},
                    "route":"record-search",
                    "connection":"registry-api",
                    "inputs":{"query":{"selector":{"role":"subject","profile":"record-query","field":"query"}}},
                    "acquisitionPosture":"field-projected",
                    "facts":{"type":"object","properties":{"record-id":{"type":"string"}}}
                },
                {
                    "id":"residence-record",
                    "pack":{"id":"residence-register","version":"3"},
                    "route":"residence-record",
                    "connection":null,
                    "inputs":{"recordId":{"selector":{"role":"subject","profile":"record-by-id","field":"record-id"}}},
                    "acquisitionPosture":"record-transformed",
                    "facts":{"type":"object","properties":{"region":{"type":"string"}}}
                },
                {
                    "id":"draft-source",
                    "pack":{"id":"draft-register","version":"1"},
                    "route":"draft-record",
                    "connection":"draft-api",
                    "inputs":{"draftId":{"selector":{"role":"subject","profile":"draft-by-id","field":"draft-id"}}},
                    "acquisitionPosture":"record-transformed",
                    "facts":{"type":"object","properties":{"draft-id":{"type":"string"}}}
                }
            ],
            "derivations":[{"id":"derive-eligible","interface":"assertion-derive/v1","digest":"sha256:reviewed","callSites":["/assertionDefinitions/eligible/derive"],"bindings":{},"capabilities":["declared-outputs"]}],
            "authority":{"authorityRevision":"sha256:active"}
        });
        let mut output = Vec::new();
        render_human(&report, &Report::new(Vec::new()), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let first_source = output.find("Source records-search").expect("first source");
        let second_source = output.find("Source income-record").expect("second source");
        let third_source = output
            .find("Source residence-record")
            .expect("third source");
        assert!(
            first_source < second_source && second_source < third_source,
            "{output}"
        );
        assert!(output.contains(
            "Source records-search: pack records-register@2; route record-search; connection registry-api"
        ));
        assert!(output.contains("Posture: field-projected"));
        assert!(output.contains("Inputs: query <- selector subject@record-query.query"));
        assert!(output.contains(
            "Source income-record: pack benefits-register@1; route income-record; connection benefits-api"
        ));
        assert!(output.contains("Facts: income (integer)"));
        assert!(output.contains("Derivation: derive-eligible"));
        assert!(output.contains("Outputs: eligible, reason"));
        assert!(output.contains("Sources not referenced by definitions:"));
        assert!(output.contains(
            "Source draft-source: pack draft-register@1; route draft-record; connection draft-api"
        ));
        assert!(output.contains("Derivation derive-eligible"));
        assert!(output.contains("authorityRevision"));
        assert!(!output.contains("Prepare:"), "{output}");
        assert!(!output.contains("extract:"), "{output}");
        assert!(!output.contains("PRIVATE-SOURCE-CANARY"), "{output}");
    }

    #[test]
    fn human_check_names_missing_deployment_inputs_and_the_skipped_proof() {
        let incomplete = json!({
            "command": "check",
            "status": "complete",
            "project": "project",
            "target": "target.yaml",
            "proof": "authoring",
            "deploymentInputs": {"complete": false, "missing": ["signer.publicJwkFile"]}
        });
        let mut output = Vec::new();
        render_human(&incomplete, &Report::new(Vec::new()), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(
            output.contains("Deployment inputs missing: signer.publicJwkFile"),
            "{output}"
        );
        assert!(output.contains("bundle check was skipped"), "{output}");

        let complete = json!({
            "command": "check",
            "status": "complete",
            "project": "project",
            "target": "target.yaml",
            "proof": "compiled-target"
        });
        let mut output = Vec::new();
        render_human(&complete, &Report::new(Vec::new()), &mut output).unwrap();
        assert!(!String::from_utf8(output).unwrap().contains("missing"));
    }
}
