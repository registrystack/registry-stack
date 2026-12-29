// SPDX-License-Identifier: Apache-2.0
//! What an editor reports over the projects the adopter tooling scaffolds.
//!
//! Project roots use product-owned discriminators. An Evidence project whose questions
//! read a named source carries no `source.openapi.yaml`, which the description reading used to
//! require of every root.
//!
//! The projects here are the shapes those two commands write, held against the server an adopter
//! runs: BReg's canonical minimal registry represents the native standalone source contract,
//! and `evidencectl init --transport sqlite-extract` writes a referenced-form
//! project with no description. What the source declares as its transport is not read by the index
//! at all; the referenced form is what decides whether a description is a prerequisite, so the
//! fixture below writes the same question shape a SQLite or a fixed-HTTP project writes.

mod support;

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use registry_language_server::ProductKind;
use serde_json::Value;
use support::lsp::LspSession;
#[path = "support/normalized.rs"]
mod normalized;

fn acceptance_project(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products")
        .join(relative)
        .canonicalize()
        .expect("the acceptance project exists")
}

#[tokio::test]
async fn a_breg_project_root_is_claimed_by_its_own_family() {
    let root = acceptance_project("breg/examples/minimal");
    let registry = root.join("registry.yaml");
    let document = fs::read_to_string(&registry).expect("registry.yaml reads");
    let mut session = LspSession::start();
    session.initialize(&root).await;
    session.open(&registry, &document, 1).await;

    assert_eq!(
        session.published_diagnostics(&registry),
        Some(Vec::<Value>::new()),
        "a Base Registry Engine project is indexed cleanly by its own family"
    );
}

#[tokio::test]
async fn an_unknown_project_root_is_not_adopted() {
    let temp = tempfile::tempdir().unwrap();
    let registry = temp.path().join("registry.yaml");
    let document =
        "apiVersion: example.org/formats/unsupported/project/v1\nkind: UnsupportedProject\n";
    fs::write(&registry, document).unwrap();
    let mut session = LspSession::start();
    session.initialize(temp.path()).await;
    session.open(&registry, document, 1).await;
    assert_eq!(session.published_diagnostics(&registry), None);
}

#[tokio::test]
async fn a_normalized_evidence_project_needs_no_openapi_description() {
    let project = normalized::Project::new(normalized::SOURCE);
    let mut session = LspSession::start();
    session.initialize(&project.root).await;
    session
        .open(&project.path(normalized::PROJECT), normalized::SOURCE, 1)
        .await;
    assert_eq!(
        session.published_diagnostics(&project.path(normalized::PROJECT)),
        Some(vec![])
    );
}

/// The directories that hold no project. `fixture-validation` holds the part of an Evidence project
/// that a test completes with an exported source.
const NOT_PROJECTS: [&str; 3] = ["fixture-validation", "node_modules", "target"];

/// Every YAML file under `directory`, in order.
fn yaml_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(directory)
        .expect("the directory lists")
        .map(|entry| entry.expect("its entry reads"))
        .collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let kind = entry.file_type().expect("its file type reads");
        if kind.is_dir() {
            if !name.to_string_lossy().starts_with('.')
                && !NOT_PROJECTS.map(OsStr::new).contains(&name.as_os_str())
            {
                yaml_files(&entry.path(), found);
            }
        } else if kind.is_file()
            && matches!(
                entry.path().extension().and_then(OsStr::to_str),
                Some("yaml" | "yml")
            )
        {
            found.push(entry.path());
        }
    }
}

#[tokio::test]
async fn every_committed_project_opens_without_a_report() {
    let repository = acceptance_project("..");
    let mut files = Vec::new();
    for directory in ["products", "deploy/examples"] {
        yaml_files(&repository.join(directory), &mut files);
    }
    let mut indexed = BTreeSet::new();
    let mut reports = Vec::new();
    for file in files {
        if indexed.contains(&file) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let mut session = LspSession::start();
        session
            .initialize(file.parent().expect("a directory"))
            .await;
        session.open(&file, &text, 1).await;
        for (path, diagnostics) in session.every_publication() {
            if indexed.insert(path.clone()) {
                for diagnostic in diagnostics {
                    reports.push(format!(
                        "{}:{}: {} {}",
                        path.strip_prefix(&repository).unwrap_or(&path).display(),
                        diagnostic["range"]["start"]["line"].as_u64().unwrap_or(0) + 1,
                        diagnostic["code"],
                        diagnostic["message"]
                    ));
                }
            }
        }
    }
    // The server publishes nothing for a file outside a project, so a product without an indexed
    // document would pass unread.
    for kind in ProductKind::ALL {
        let product = match kind {
            ProductKind::EvidenceOid4vci | ProductKind::EvidenceOid4vp => "evidence",
            _ => kind.name(),
        };
        let directory = repository.join("products").join(product);
        assert!(
            indexed.iter().any(|path| path.starts_with(&directory)),
            "{product}: no project was read"
        );
    }
    println!("{} documents indexed", indexed.len());
    assert!(
        reports.is_empty(),
        "{} reports:\n{}",
        reports.len(),
        reports.join("\n")
    );
}
