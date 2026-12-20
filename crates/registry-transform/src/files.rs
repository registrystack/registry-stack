// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use registry_adapter_transform::{
    is_clean_mapping_path, parse_exact_json, parse_exact_schema_json, AdapterMapping,
    MAXIMUM_DOCUMENT_BYTES,
};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use super::{Failure, Run};

fn local(path: &Path) -> bool {
    let text = path.as_os_str().as_encoded_bytes();
    !text.is_empty() && !text.starts_with(b"//") && !text.contains(&b':') && !text.contains(&b'\\')
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn read(path: &Path, limit: usize, config: bool) -> Result<Vec<u8>, Failure> {
    let unavailable = |_| Failure::Unavailable(if config { "config" } else { "input" });
    let invalid = || {
        if config {
            Failure::Config(
                "Use a regular local configuration file without links, within the size limit.",
            )
        } else {
            Failure::Input("Use a regular local JSON file without links.")
        }
    };
    // Check before opening so that a named pipe cannot block the reader.
    if !local(path) || !fs::symlink_metadata(path).map_err(unavailable)?.is_file() {
        return Err(invalid());
    }
    let file = File::open(path).map_err(unavailable)?;
    let metadata = file.metadata().map_err(unavailable)?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    let oversized = || if config { invalid() } else { Failure::Budget };
    if metadata.len() > limit as u64 {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unavailable)?;
    if bytes.len() > limit {
        return Err(oversized());
    }
    Ok(bytes)
}

pub(super) fn schema(model: &Path, relative: &str) -> Result<Value, Failure> {
    const INVALID: Failure =
        Failure::Config("Use a relative targetSchema inside the model directory without links.");
    if !is_clean_mapping_path(relative) {
        return Err(INVALID);
    }
    let root = parent(model);
    let mut path = root.to_path_buf();
    let mut parts = relative.split('/').peekable();
    while let Some(name) = parts.next() {
        path.push(name);
        if parts.peek().is_some() && !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Err(INVALID);
        }
    }
    let bytes = read(&path, 256 * 1024, true)?;
    parse_exact_schema_json(&bytes).map_err(|_| {
        Failure::Config("Check targetSchema for invalid JSON, repeated keys or lossy numbers.")
    })
}

fn dataset(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|rows| rows.iter().all(Value::is_object))
}

pub(super) fn input(run: &Run, model: &AdapterMapping) -> Result<Value, Failure> {
    let names = model.dataset_names();
    const DATASETS: Failure = Failure::Input(
        "Supply exactly one array of JSON objects for each dataset named by the model.",
    );
    let mut remaining = MAXIMUM_DOCUMENT_BYTES;
    let mut load = |path: &Path| {
        let bytes = read(path, remaining, false)?;
        remaining -= bytes.len();
        parse_exact_json(&bytes).map_err(|_| {
            Failure::Input("Supply one JSON document with unique keys and lossless numbers.")
        })
    };
    if let Some(path) = &run.input {
        let value = load(path)?;
        let object = value
            .as_object()
            .ok_or(Failure::Input("Supply a JSON object for --input."))?;
        if !names.is_empty() {
            let fields = model.root_fields();
            if !names
                .iter()
                .all(|name| object.get(*name).is_some_and(dataset))
                || !object.keys().all(|key| fields.contains(key))
            {
                return Err(DATASETS);
            }
        }
        return Ok(value);
    }

    // Validate the entire name set before opening even the first supplied path.
    let mut paths = BTreeMap::new();
    for arg in &run.dataset {
        let (name, path) = arg.split_once('=').ok_or(DATASETS)?;
        if !names.contains(name) || path.is_empty() || paths.insert(name, path).is_some() {
            return Err(DATASETS);
        }
    }
    if paths.len() != names.len() {
        return Err(DATASETS);
    }
    let mut document = serde_json::Map::new();
    for (name, path) in paths {
        let value = load(Path::new(path))?;
        if !dataset(&value) {
            return Err(DATASETS);
        }
        document.insert(name.to_owned(), value);
    }
    Ok(Value::Object(document))
}

/// The temporary file is private and on the destination filesystem. Drop
/// removes it on every failed write, sync, report or no-clobber publication.
pub(super) fn publish(
    path: &Path,
    result: &Value,
    report: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let name = path.file_name().ok_or(Failure::Output)?;
    // Path::file_name normalises a trailing slash or "/." away, but the
    // OS will refuse to publish a regular file at either spelling.
    if !local(path)
        || !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes())
    {
        return Err(Failure::Output);
    }
    // The private file is also the exclusive reservation for this name.
    // Canonically equivalent names can straddle the component limit. Use
    // the same spelling to select and derive the reservation in both cases.
    // Only the temporary name is normalised, never the destination.
    let normalized: String = name.to_string_lossy().nfc().collect();
    let mut slot = OsString::from(".registry-transform-");
    if slot.len() + normalized.len() + 4 > 255 {
        // Hashing the original case would lose case-insensitive matching.
        let folded = normalized.to_lowercase();
        let digest = registry_platform_config::sha256_uri(folded.as_bytes());
        slot.push(digest.trim_start_matches("sha256:"));
    } else {
        slot.push(normalized);
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(&slot)
        .suffix(".tmp")
        .rand_bytes(0)
        .tempfile_in(parent(path))
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Failure::OutputReserved,
            _ => Failure::Output,
        })?;
    // A previous writer may have finished just before we acquired the slot.
    if !fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Err(Failure::Output);
    }
    serde_json::to_writer(&mut tmp, result).map_err(|_| Failure::Output)?;
    tmp.flush()
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|_| Failure::Output)?;
    // Make publication the last fallible operation. A closed stdout pipe
    // must never leave a result behind a nonzero exit status.
    report()?;
    tmp.persist_noclobber(path).map_err(|_| Failure::Output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_variants_of_a_long_output_cannot_both_report_for_the_same_file() {
        check_reservation_aliases(
            &format!("{}.json", "r".repeat(240)),
            &format!("{}.JSON", "r".repeat(240)),
        );
    }

    #[test]
    fn equivalent_accent_spellings_cannot_both_report_across_the_slot_length_limit() {
        for count in [224, 237] {
            check_reservation_aliases(
                &format!("{}Å.json", "r".repeat(count)),
                &format!("{}A\u{30a}.json", "r".repeat(count)),
            );
        }
    }

    fn check_reservation_aliases(first_name: &str, other_name: &str) {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join(first_name);
        let other = dir.path().join(other_name);
        let result = serde_json::json!({"id":"first"});
        let mut reports = 0;
        let first = publish(&output, &result, || {
            let second = publish(&other, &serde_json::json!({"id":"second"}), || {
                reports += 1;
                Ok(())
            });
            if second.is_ok() {
                // Distinct names are allowed on case-sensitive volumes.
                assert!(!output.exists(), "two reports for the same destination");
                assert_eq!(reports, 1);
            } else {
                assert!(matches!(second, Err(Failure::OutputReserved)));
                assert_eq!(reports, 0);
            }
            Ok(())
        });
        assert!(first.is_ok());
        assert_eq!(
            fs::read(output).unwrap(),
            serde_json::to_vec(&result).unwrap()
        );
    }

    #[test]
    fn a_competing_writer_cannot_report_while_publication_is_in_progress() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("result.json");
        let winner = serde_json::json!({"id": "first"});
        // Pause the first writer between report and persistence. A second
        // writer sees no result yet, but must leave stdout untouched.
        let mut competing_reports = 0;
        let first = publish(&output, &winner, || {
            assert!(!output.exists());
            let second = publish(&output, &serde_json::json!({"id":"second"}), || {
                competing_reports += 1;
                Ok(())
            });
            assert_eq!(competing_reports, 0);
            assert!(matches!(second, Err(Failure::OutputReserved)));
            Ok(())
        });
        assert!(first.is_ok());
        assert_eq!(
            fs::read(output).unwrap(),
            serde_json::to_vec(&winner).unwrap()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
