// SPDX-License-Identifier: Apache-2.0
//! An unattended activation of a package with the same files and the same schema
//! rests on one assumption: which release built a package changes how it is read
//! and installed, and nothing about how the registry behaves afterwards. This
//! list names every function that asks for that release, so that another one is
//! a decision and not an accident.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What hands the release on, or an answer about it. A function that uses one
/// of them asks for the release too.
const HANDED_ON: [&str; 11] = [
    "compiler.release",
    "compiler_release",
    "parse_compiler_release",
    "sealed_by_an_earlier_release",
    "built_by_this_release",
    "crosses_compiler_release",
    "converts_legacy_display_in_same_release",
    "predates_action_continuations",
    "sealed_without_continuations",
    "predates_hook_retention_function",
    "predates_prepared_indexes",
];

const HANDS_ON: &str = "hands the release on, or an answer about it";
const READS_FILES: &str =
    "reads and verifies the files in the form of the release that wrote them. Equal files read the same";
const KNOWS_THE_CATALOG: &str =
    "knows what the release installed in the database. The trial installation compares it";
const ACTIVATES: &str = "chooses how the activation runs, or what a plan and a reason say about it";

const NAMES_A_STEP: &str = "chooses the next step that the message of a refused command names";

/// A file, why its functions ask for the release, and the functions.
const READERS: &[(&str, &str, &[&str])] = &[
    (
        "registry-breg/src/instance_claim.rs",
        NAMES_A_STEP,
        &["from_runtime_config", "from_startup"],
    ),
    (
        "registry-breg/src/migration.rs",
        ACTIVATES,
        &[
            "activate_inner",
            "active_package_state",
            "changed_catalog_finding",
            "of",
            "predecessor_state_finding",
            "successor_plan_content",
        ],
    ),
    (
        "registry-breg/src/package.rs",
        HANDS_ON,
        &[
            "built_by_this_release",
            "compiler_release",
            "converts_legacy_display_in_same_release",
            "crosses_compiler_release",
            "membership_locks",
            "predates_action_continuations",
            "predates_hook_retention_function",
            "predates_prepared_indexes",
            "predecessor_release_is_later_than_reader",
            "sealed_by_an_earlier_release",
        ],
    ),
    (
        "registry-breg/src/package.rs",
        READS_FILES,
        &[
            "classify_predecessor_seal",
            "load_predecessor_closure",
            "package_predecessor_governed_model",
            "predecessor_compiler",
            "predecessor_module_digest",
            "project_rehearsal_baseline",
            "validate_intrinsic_bindings",
            "validate_predecessor_compiler_release",
        ],
    ),
    (
        "registry-breg/src/postgres/catalog.rs",
        KNOWS_THE_CATALOG,
        &[
            "base",
            "catalog_drift_objects",
            "for_predecessor",
            "of_package",
        ],
    ),
    (
        "registry-breg/src/postgres/interlock.rs",
        KNOWS_THE_CATALOG,
        &[
            "begin_successor_in",
            "holds_table_left_out_of",
            "reconcile_package_runtime_acl_in",
        ],
    ),
    (
        "registry-breg/src/unattended.rs",
        ACTIVATES,
        &[
            "after",
            "of",
            "rehearsed_step",
            "release_reasons",
            "successor_reasons",
            "unattended_record",
        ],
    ),
];

fn is_word(character: Option<char>) -> bool {
    character.is_some_and(|character| character.is_alphanumeric() || character == '_')
}

fn uses(body: &str, word: &str) -> bool {
    body.match_indices(word).any(|(at, _)| {
        !is_word(body[..at].chars().next_back()) && !is_word(body[at + word.len()..].chars().next())
    })
}

/// The functions of formatted Rust that use a word of [`HANDED_ON`]. Test
/// modules and comments are left out.
fn readers(source: &str) -> BTreeSet<String> {
    let mut bodies: Vec<(String, String)> = Vec::new();
    let (mut in_item, mut for_tests, mut in_tests) = (false, false, false);
    for line in source.lines() {
        let code = line.trim();
        if line == "}" {
            (in_item, in_tests) = (false, false);
            continue;
        }
        if line == "#[cfg(test)]" {
            for_tests = true;
            continue;
        }
        if for_tests && !line.starts_with('#') {
            for_tests = false;
            in_tests = line.ends_with('{');
        }
        if in_tests || code.starts_with("//") {
            continue;
        }
        let mut code = code;
        if let Some((before, after)) = code.split_once("fn ") {
            let name = after
                .split(|character: char| !is_word(Some(character)))
                .next()
                .unwrap_or_default();
            if !name.is_empty() && !is_word(before.chars().next_back()) {
                bodies.push((name.to_owned(), String::new()));
                in_item = true;
                code = &after[name.len()..];
            }
        }
        if let Some((_, body)) = bodies.last_mut().filter(|_| in_item) {
            if !code.starts_with('.') {
                body.push('\n');
            }
            body.push_str(code);
        }
    }
    bodies
        .into_iter()
        .filter(|(_, body)| HANDED_ON.iter().any(|word| uses(body, word)))
        .map(|(name, _)| name)
        .collect()
}

fn rust_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() {
            if name != "tests" {
                rust_files(&path, files);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" {
            files.push(path);
        }
    }
}

#[test]
fn every_reader_of_the_release_that_built_a_package_is_a_decision() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for sources in ["registry-breg/src", "registry-bregctl/src"] {
        rust_files(&crates.join(sources), &mut files);
    }
    let found: BTreeMap<String, BTreeSet<String>> = files
        .iter()
        .map(|path| {
            let file = path.strip_prefix(crates).unwrap().to_str().unwrap();
            let source = std::fs::read_to_string(path).unwrap();
            (file.to_owned(), readers(&source))
        })
        .filter(|(_, readers)| !readers.is_empty())
        .collect();
    let mut decided: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (file, why, functions) in READERS {
        let decided = decided.entry((*file).to_owned()).or_default();
        for function in *functions {
            assert!(
                decided.insert((*function).to_owned()),
                "{file} lists `{function}` twice, once as one that {why}"
            );
        }
    }
    assert_eq!(
        found, decided,
        "a function reads which release built a package, or no longer does. Can the registry \
         behave differently after an activation because of it, although every file and the schema \
         are the same? If not, name the function in READERS with the reason. If it can, \
         `release_reasons` in unattended.rs has to send such a package to a person"
    );
}

#[test]
fn a_reader_is_found_wherever_the_formatter_breaks_the_line() {
    let source = "
/// Reads compiler.release in a comment.
fn broken() {
    let release = manifest
        .compiler
        .release
        .as_deref();
}

impl Package {
    // built_by_this_release
    fn neither(&self) -> bool {
        self.is_built_by_this_release_too()
    }

    pub(crate) fn asks(&self) -> bool {
        self.built_by_this_release()
    }

    fn built_by_this_release(&self) -> bool {
        true
    }
}

struct Catalog {
    sealed_without_continuations: bool,
}

#[cfg(test)]
mod checks {
    fn tested() {
        package.compiler_release();
    }
}

fn after_the_tests() {
    package.compiler_release();
}
";
    assert_eq!(
        readers(source),
        ["after_the_tests", "asks", "broken"]
            .map(str::to_owned)
            .into()
    );
}
