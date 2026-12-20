// SPDX-License-Identifier: Apache-2.0

//! Both commands load the same reviewed artifacts, never scripts or runtime files.

use std::path::Path;

use registry_adapter_core::{
    check_pack_structure, AdapterPack, ADAPTER_PACK_API_VERSION, ADAPTER_PACK_KIND,
};
use registry_adapter_transform::{
    AdapterMapping, MappingTarget, TransformPlan, ADAPTER_MAPPING_FORMAT,
};
use registry_platform_config::AuthoredExpressions;
use registry_platform_yaml::{
    ApiVersion, Decoded, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, Reader, Report,
    Severity, MAXIMUM_DOCUMENT_BYTES,
};
use serde::de::DeserializeOwned;

use super::{files, Failure, Model};

const PACK: FormatSpec<'static> = FormatSpec {
    kind: ADAPTER_PACK_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ADAPTER_PACK_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
const INVALID: Failure =
    Failure::Config("Correct the reported configuration problems and check again.");

// Keep the source position and category, without echoing unknown YAML keys,
// environment expressions or command-line paths.
fn report(kind: &str, report: &Report) {
    for finding in report.diagnostics() {
        let level = match finding.severity {
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        let position = finding
            .source
            .as_ref()
            .and_then(|s| Some(format!(":{}:{}", s.line?, s.column?)))
            .unwrap_or_default();
        eprintln!("{level}[{}] {kind}{position}", finding.code);
    }
}

fn decode<T: DeserializeOwned>(
    path: &Path,
    format: &FormatSpec<'static>,
) -> Result<Decoded<T>, Failure> {
    let bytes = files::read(path, MAXIMUM_DOCUMENT_BYTES, true)?;
    let mut hook = AuthoredExpressions;
    Reader::new(format.kind)
        .with_hook(&mut hook)
        .decode::<T>(&bytes, &Expect::one(format))
        .map_err(|problems| {
            report(format.kind, &problems);
            INVALID
        })
}

fn check(
    document: &Document,
    findings: Vec<Diagnostic>,
    deny_warnings: bool,
) -> Result<(), Failure> {
    let located = findings.iter().map(|finding| {
        document.diagnostic_at_value(
            finding.severity,
            &finding.code,
            &finding.path,
            &finding.message,
            &finding.suggested_action,
        )
    });
    let problems = document.report_with(located);
    report(document.file(), &problems);
    if problems.has_errors() || (deny_warnings && problems.warning_count() > 0) {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn compile(settings: &Model) -> Result<TransformPlan, Failure> {
    let deny = settings.deny_warnings;
    let decoded = decode::<AdapterMapping>(&settings.model, &ADAPTER_MAPPING_FORMAT)?;
    let model = decoded.value;
    if model.mapping.target == MappingTarget::SourceRequest {
        return Err(Failure::Config(
            "Use adapterctl mapping check for a source-request mapping.",
        ));
    }
    let schema = files::schema(&settings.model, &model.mapping.target_schema)?;
    let tables = if let Some(path) = &settings.pack {
        let pack = decode::<AdapterPack>(path, &PACK)?;
        check(&pack.document, check_pack_structure(&pack.value), deny)?;
        pack.value.code_maps.into_vec()
    } else if model.code_map_ids().is_empty() {
        Vec::new()
    } else {
        return Err(Failure::Config(
            "Supply the reviewed code maps with --pack.",
        ));
    };
    match TransformPlan::compile(&model, &schema, &tables) {
        Ok(plan) => {
            check(&decoded.document, Vec::new(), deny)?;
            Ok(plan)
        }
        Err(findings) => {
            check(&decoded.document, findings, deny)?;
            Err(INVALID)
        }
    }
}
