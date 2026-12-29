// SPDX-License-Identifier: Apache-2.0

//! Deterministic public contracts for the document types of a bundle. The
//! members match the Notifications export, so one reader compares both.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::bundle::Bundle;
use crate::problem::{DocumentGenerationProblem, ProblemKind};

const API_VERSION: &str = "id.registrystack.org/formats/document-generation/template-contracts/v1";
const KIND: &str = "DocumentGenerationTemplateContracts";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateContracts<'a> {
    api_version: &'static str,
    kind: &'static str,
    templates: Vec<TemplateContract<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateContract<'a> {
    id: &'a str,
    version: String,
    locales: Vec<&'a str>,
    /// Absent when the document type accepts any data.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_schema: Option<&'a Value>,
}

/// Write one create-only export. The returned count is the number of
/// document types in it.
pub(crate) fn write(bundle: &Bundle, output: &Path) -> Result<usize, DocumentGenerationProblem> {
    let failed =
        |detail: String| DocumentGenerationProblem::new(ProblemKind::InvalidArgument, detail);
    let templates: Vec<_> = bundle
        .documents
        .values()
        .map(|document| {
            let mut locales: Vec<_> = document.spec.locales().iter().map(String::as_str).collect();
            locales.sort_unstable();
            TemplateContract {
                id: &document.spec.id,
                version: document.spec.version.to_string(),
                locales,
                data_schema: document.schema.as_ref(),
            }
        })
        .collect();
    let count = templates.len();
    let mut bytes = serde_json::to_vec(&TemplateContracts {
        api_version: API_VERSION,
        kind: KIND,
        templates,
    })
    .map_err(|error| {
        failed(format!(
            "the template contracts could not be encoded: {error}"
        ))
    })?;
    bytes.push(b'\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|error| {
            failed(format!(
                "the output file {} could not be created: {error}",
                output.display()
            ))
        })?;
    file.write_all(&bytes)
        .map_err(|error| failed(format!("the output file could not be written: {error}")))?;
    Ok(count)
}
