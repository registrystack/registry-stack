// SPDX-License-Identifier: Apache-2.0

//! Exact preview expectations. Only names from the target schema can appear
//! in a difference. Neither JSON document supplies diagnostic text.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use registry_adapter_core::{
    is_clean_mapping_path, parse_exact_json, target_tree, AdapterPreviewExpectations,
    IngestionMode, MappingCode, MappingTarget, SampleExpectation, TargetNode,
    ADAPTER_PREVIEW_EXPECTATIONS_KIND,
};
use registry_platform_yaml::{Diagnostic, Node, NodeValue, Position, Report};
use serde_json::Value;

use super::{model_failure, sample_name, Loaded, MAXIMUM_INPUT_BYTES};

/// The YAML reader preserves source spans but stores floats as binary64.
/// Visit numeric values in source order, advancing the character cursor
/// only once even for a long flow sequence. Quoted scalars stay strings.
pub(super) fn yaml_numbers(root: &Node, bytes: &[u8]) -> bool {
    fn visit(node: &Node, check: &mut impl FnMut(Position, f64) -> bool) -> bool {
        match &node.value {
            NodeValue::Integer(n) => i64::try_from(*n).is_ok(),
            NodeValue::Float(n) => check(node.span.start, *n),
            NodeValue::Sequence(list) => list.iter().all(|n| visit(n, check)),
            NodeValue::Mapping(entries) => entries.iter().all(|e| visit(&e.value, check)),
            _ => true,
        }
    }
    let Ok(source) = std::str::from_utf8(bytes) else {
        return false;
    };
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut cursor = source.char_indices().peekable();
    let (mut line, mut column) = (1, 1);
    visit(root, &mut |at, value| {
        while (line, column) < (at.line, at.column) {
            match cursor.next() {
                None => return false,
                Some((_, '\n')) => {
                    line += 1;
                    column = 1;
                }
                Some(_) => column += 1,
            }
        }
        let Some(&(start, _)) = cursor.peek() else {
            return false;
        };
        let token = source[start..]
            .split(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
            .next()
            .unwrap_or_default();
        parse_exact_json(token.as_bytes()).is_ok_and(|n| n.is_f64() && n.as_f64() == Some(value))
    })
}

/// Check every named output, but keep only those needed by this preview.
pub(super) fn read_outputs(
    expectations: &AdapterPreviewExpectations,
    file: &Path,
    passed: &[&Path],
    report: &mut Report,
    files: &mut usize,
) -> BTreeMap<String, Value> {
    let mut outputs = BTreeMap::new();
    for (name, expectation) in &expectations.samples {
        let SampleExpectation::Accepted {
            output_file: Some(relative),
        } = expectation
        else {
            continue;
        };
        let name = name.as_str();
        let Some(value) = read_output(file, relative, files) else {
            let token = name.replace('~', "~0").replace('/', "~1");
            let mut finding = Diagnostic::error(
                MappingCode::ExpectationOutputInvalid.code(),
                format!("/samples/{token}/outputFile"),
                "the expected output is not a readable, bounded JSON file directly under outputs/",
                "Use outputs/name.json beside expected.yaml. Use regular files without links, at most 1 MiB, with unique keys and numbers that round-trip exactly.",
            );
            finding.artifact = Some(ADAPTER_PREVIEW_EXPECTATIONS_KIND.to_owned());
            model_failure(report, file, finding);
            continue;
        };
        if passed.iter().any(|input| sample_name(input) == name) {
            outputs.insert(name.to_owned(), value);
        }
    }
    outputs
}

fn read_output(file: &Path, relative: &str, files: &mut usize) -> Option<Value> {
    let name = relative.strip_prefix("outputs/")?;
    if !is_clean_mapping_path(relative)
        || name.contains('/')
        || Path::new(name).extension()? != "json"
    {
        return None;
    }
    let directory = file.parent()?.join("outputs");
    let path = directory.join(name);
    if !fs::symlink_metadata(file).ok()?.is_file()
        || !fs::symlink_metadata(&directory).ok()?.is_dir()
        || !fs::symlink_metadata(&path).ok()?.is_file()
    {
        return None;
    }
    let source = File::open(path).ok()?;
    let metadata = source.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAXIMUM_INPUT_BYTES {
        return None;
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return None;
    }
    let mut bytes = Vec::new();
    source
        .take(MAXIMUM_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    *files += 1;
    if bytes.len() as u64 > MAXIMUM_INPUT_BYTES {
        return None;
    }
    parse_exact_json(&bytes).ok()
}

/// Value equality preserves integer identity, the integer/float distinction,
/// object membership (including null), and array order. Walk only mismatches
/// to locate a declared target.
pub(super) fn difference(loaded: &Loaded, actual: &Value, expected: &Value) -> Option<String> {
    if actual == expected {
        return None;
    }
    let tree = loaded
        .schema
        .as_ref()
        .and_then(target_tree)
        .unwrap_or_default();
    let mapping = &loaded.mapping.mapping;
    let (actual, expected) = if mapping.target == MappingTarget::Ingestion
        && mapping.ingestion_mode == Some(IngestionMode::Proposal)
    {
        // Only the proposal input has targets in the mapping. A difference
        // anywhere else in the envelope belongs to the root.
        let Some(input) = expected.pointer("/startInput/input") else {
            return Some("root".to_owned());
        };
        if expected.as_object().is_none_or(|object| object.len() != 2)
            || expected["startInput"]
                .as_object()
                .is_none_or(|object| object.len() != 1)
            || expected.get("submitBody") != actual.get("submitBody")
        {
            return Some("root".to_owned());
        }
        (&actual["startInput"]["input"], input)
    } else {
        (actual, expected)
    };
    Some(differing_target(actual, expected, &tree, "root"))
}

fn differing_target(
    actual: &Value,
    expected: &Value,
    children: &[TargetNode],
    parent: &str,
) -> String {
    match (actual, expected) {
        (Value::Object(left), Value::Object(right)) => {
            let mut paths = Vec::new();
            for child in children {
                let path = if child.schema_type.as_deref() == Some("array") {
                    format!("{}[]", child.path.trim_end_matches("[]"))
                } else {
                    child.path.clone()
                };
                match (left.get(&child.key), right.get(&child.key)) {
                    (Some(a), Some(b)) if a != b => paths.push(differing_target(
                        a,
                        b,
                        child.children.as_deref().unwrap_or_default(),
                        &path,
                    )),
                    (None, Some(_)) | (Some(_), None) => paths.push(path),
                    _ => {}
                }
            }
            paths.into_iter().min().unwrap_or_else(|| parent.to_owned())
        }
        (Value::Array(left), Value::Array(right)) if left.len() == right.len() => left
            .iter()
            .zip(right)
            .filter(|(a, b)| a != b)
            .map(|(a, b)| differing_target(a, b, children, parent))
            .min()
            .unwrap_or_else(|| parent.to_owned()),
        _ => parent.to_owned(),
    }
}
