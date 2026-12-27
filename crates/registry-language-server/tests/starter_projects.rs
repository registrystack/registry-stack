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

use std::{fs, path::PathBuf};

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
