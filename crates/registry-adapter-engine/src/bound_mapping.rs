// SPDX-License-Identifier: Apache-2.0

//! The host selects the target and all bytes from a single governed
//! closure. A model can neither select an extra file nor supply its own
//! code tables. Check and compile one captured copy of every member.

use std::path::Path;

use registry_adapter_core::{
    is_clean_mapping_path, AdapterMapping, CodeMap, IngestionMode, MappingPin, MappingTarget,
    ADAPTER_MAPPING_FORMAT, MAXIMUM_GENERATED_SCRIPT_BYTES,
};
use registry_adapter_transform::{parse_exact_schema_json, TransformPlan};
use registry_platform_config::{sha256_uri, AuthoredExpressions};
use registry_platform_yaml::{Digest, Expect, Reader};

use crate::artifacts::ArtifactSource;
use crate::project_transform::ProjectTransformError;

pub(crate) struct Binding<'a> {
    pub model: &'a MappingPin,
    pub script: &'a str,
    pub digest: &'a Digest,
    pub entrypoint: &'a str,
    pub schema: &'a MappingPin,
    pub tables: &'a [CodeMap],
    pub target: MappingTarget,
    pub ingestion_mode: Option<IngestionMode>,
}

pub(crate) fn compile_binding<S: ArtifactSource + ?Sized>(
    artifacts: &S,
    binding: Binding<'_>,
) -> Result<TransformPlan, ProjectTransformError> {
    use ProjectTransformError::{SchemaInvalid, ScriptInvalid};
    let file = Path::new(&binding.model.file);
    let directory = file.parent().ok_or(ScriptInvalid)?;
    let captured = |file: &str, digest: &Digest, max: usize, fault| {
        if !is_clean_mapping_path(file) {
            return Err(fault);
        }
        let scope = if file == binding.model.file {
            Path::new("")
        } else {
            directory
        };
        let bytes = artifacts
            .read_reviewed(file, scope, max)
            .map_err(|_| fault)?;
        if sha256_uri(&bytes) != digest.as_str() {
            return Err(fault);
        }
        Ok(bytes)
    };
    let model_bytes = captured(
        &binding.model.file,
        &binding.model.digest,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES,
        ScriptInvalid,
    )?;
    let model = Reader::new(binding.model.file.as_str())
        .with_hook(&mut AuthoredExpressions)
        .decode::<AdapterMapping>(&model_bytes, &Expect::one(&ADAPTER_MAPPING_FORMAT))
        .map_err(|_| ScriptInvalid)?
        .value;
    if model.mapping.target != binding.target
        || model.mapping.ingestion_mode != binding.ingestion_mode
        || model.mapping.entrypoint != binding.entrypoint
        || directory.join(&model.mapping.script) != Path::new(binding.script)
        || directory.join(&model.mapping.target_schema) != Path::new(&binding.schema.file)
    {
        return Err(ScriptInvalid);
    }
    let schema_bytes = captured(
        &binding.schema.file,
        &binding.schema.digest,
        256 * 1024,
        SchemaInvalid,
    )?;
    let schema = parse_exact_schema_json(&schema_bytes).map_err(|_| SchemaInvalid)?;
    let script = captured(
        binding.script,
        binding.digest,
        MAXIMUM_GENERATED_SCRIPT_BYTES,
        ScriptInvalid,
    )?;
    let name = file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(ScriptInvalid)?;
    TransformPlan::compile_reviewed(&model, &schema, binding.tables, name, &script)
        .map_err(|_| ScriptInvalid)
}
