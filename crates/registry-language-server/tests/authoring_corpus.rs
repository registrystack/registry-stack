// SPDX-License-Identifier: Apache-2.0
//! Shared synthetic authoring cases from a consumer's point of view.

mod support;

use registry_language_server::{ProductKind, ProjectIndex};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use support::lsp::{uri, LspSession};
use tower_lsp_server::ls_types::Position;

#[test]
fn binary_advertises_the_query_and_its_offline_inputs() {
    let result = Command::new(env!("CARGO_BIN_EXE_registry-language-server"))
        .arg("--authoring-capabilities")
        .output()
        .expect("the built server starts");
    assert!(
        result.status.success(),
        "build a registry-language-server supporting registry-authoring/v1"
    );
    let info: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(info["protocol"], "registry-authoring/v1");
    assert_eq!(info["build"], env!("CARGO_PKG_VERSION"));
    for operation in ["definition", "references", "completion", "diagnostics"] {
        assert!(info["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op == operation));
    }
    assert!(info["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|schema| { schema["product"] == "breg" && schema["file"] == "registry.yaml" }));
}

const REGISTRY: &str = include_str!("authoring_corpus/harbour/licences/registry.yaml");

fn cases() -> Value {
    serde_json::from_str(include_str!("authoring_corpus/cases.json")).unwrap()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/authoring_corpus/harbour")
        .canonicalize()
        .unwrap()
}

#[test]
fn native_reference_scope_and_edit_ranges_match_the_consumer_corpus() {
    let cases = cases();
    let path = root().join("licences/registry.yaml");
    let project = ProjectIndex::load_product(path.parent().unwrap(), ProductKind::Breg).unwrap();
    assert!(
        project.diagnostics().is_empty(),
        "{:?}",
        project.diagnostics()
    );
    let cursor: Position = serde_json::from_value(cases["replacement"]["start"].clone()).unwrap();
    let definitions = project.definitions_at(&path, cursor);
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].path, path);
    assert_eq!(json!(definitions[0].range), cases["definition"]);
    let symbol = project
        .symbols()
        .iter()
        .find(|s| s.location == definitions[0])
        .unwrap();
    assert_eq!(symbol.kind.label(), "BReg field");
    assert_eq!(symbol.name, cases["identity"]["key"]);
    assert_eq!(json!(symbol.container_name), cases["identity"]["container"]);
    let uses = project.references_at(&path, definitions[0].range.start, false);
    assert!(uses.iter().all(|loc| loc.path == path));
    assert_eq!(
        json!(uses.iter().map(|loc| loc.range).collect::<Vec<_>>()),
        cases["references"]
    );
    let options = project.completions_at(&path, cursor);
    assert!(options
        .iter()
        .all(|c| c.label == c.new_text && json!(c.range) == cases["replacement"]));
    assert_eq!(
        json!(options.iter().map(|c| &c.label).collect::<Vec<_>>()),
        cases["completion"]
    );

    let other = root().join("archive/registry.yaml");
    let archive = ProjectIndex::load_product(other.parent().unwrap(), ProductKind::Breg).unwrap();
    let target = archive.definitions_at(&other, Position::new(26, 27));
    assert_eq!(target.len(), 1);
    assert_eq!(target[0].path, other);
    assert_eq!(target[0].range.start, Position::new(15, 13));
    assert_eq!(target[0].range.end, Position::new(15, 27));
}

#[tokio::test]
async fn native_lsp_honours_the_same_ranges_and_separates_unsaved_edits() {
    let cases = cases();
    let root = root();
    let path = root.join("licences/registry.yaml");
    let mut lsp = LspSession::start();
    lsp.initialize(&root).await;
    let other = root.join("archive/registry.yaml");
    lsp.open(&other, &std::fs::read_to_string(&other).unwrap(), 1)
        .await;
    lsp.open(&path, REGISTRY, 1).await;
    let at = json!({"textDocument":{"uri":uri(&path)},"position":cases["replacement"]["start"]});
    let definition = lsp.request("textDocument/definition", at.clone()).await;
    assert_eq!(
        definition,
        json!([{"uri":uri(&path),"range":cases["definition"]}])
    );
    let mut references = at.clone();
    references["context"] = json!({"includeDeclaration":false});
    let locations = lsp.request("textDocument/references", references).await;
    let expected: Vec<_> = cases["references"]
        .as_array()
        .unwrap()
        .iter()
        .map(|range| json!({"uri":uri(&path),"range":range}))
        .collect();
    assert_eq!(locations, json!(expected));
    let completion = lsp.request("textDocument/completion", at.clone()).await;
    let candidates = completion["items"].as_array().unwrap();
    assert_eq!(
        json!(candidates
            .iter()
            .map(|item| &item["label"])
            .collect::<Vec<_>>()),
        cases["completion"]
    );
    for item in candidates {
        assert_eq!(
            item["textEdit"],
            json!({"newText":item["label"],"range":cases["replacement"]})
        );
    }

    let draft = REGISTRY.replace("fields: [licence-number]", "fields: [shelf-mark]");
    lsp.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":uri(&path),"version":2},
                "contentChanges":[{"text":draft}]}),
    )
    .await;
    let diagnostics = lsp.published_diagnostics(&path).unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["source"], "breg");
    assert_eq!(diagnostics[0]["code"], "breg/unknown");
    assert_eq!(
        diagnostics[0]["range"],
        json!({"start":{"line":51,"character":23},"end":{"line":51,"character":33}})
    );
    let missing = lsp.request("textDocument/definition", at).await;
    assert!(missing.is_null() || missing == json!([]));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), REGISTRY);
}

#[test]
fn non_bmp_prefix_and_mixed_line_endings_preserve_the_exact_selected_token() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("registry.yaml");
    let bytes = concat!(
        "\u{feff}apiVersion: id.registrystack.org/formats/breg/project/v1\r\n",
        "kind: BRegProject\n",
        "recordTypes:\r\n",
        "  licence:\n",
        "    titleField: licence-number  \r\n",
        "    fields:\r\n",
        "      - {label: '⛵🛟', id: licence-number, type: string}  \n",
    );
    std::fs::write(&path, bytes).unwrap();
    let index = ProjectIndex::load_product(&root, ProductKind::Breg).unwrap();
    let definitions = index.definitions_at(&path, Position::new(4, 18));
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].path, path);
    let start = "      - {label: '⛵🛟', id: ".encode_utf16().count() as u32;
    assert_eq!(definitions[0].range.start, Position::new(6, start));
    assert_eq!(definitions[0].range.end, Position::new(6, start + 14));
    assert_eq!(std::fs::read(&path).unwrap(), bytes.as_bytes());
}

#[test]
fn mixed_licence_reference_replaces_one_token_and_follows_the_new_field() {
    use sha2::{Digest, Sha256};
    let case: Value = serde_json::from_str(include_str!("authoring_corpus/mixed.json")).unwrap();
    let saved: String = case["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("registry.yaml");
    let cursor: Position = serde_json::from_value(case["selection"]["start"].clone()).unwrap();
    let check = |source: &str, expectation: &Value| {
        assert_eq!(
            Sha256::digest(source.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            expectation["sha256"]
        );
        std::fs::write(&path, source).unwrap();
        let index = ProjectIndex::load_product(&root, ProductKind::Breg).unwrap();
        let definition = index.definitions_at(&path, cursor);
        assert_eq!(definition.len(), 1);
        assert_eq!(definition[0].path, path);
        assert_eq!(json!(definition[0].range), expectation["definition"]);
        assert_eq!(std::fs::read(&path).unwrap(), source.as_bytes());
        index.completions_at(&path, cursor)
    };
    let edits = check(&saved, &case["saved"]);
    let edit = edits.iter().find(|e| e.label == "holder-name").unwrap();
    assert_eq!(json!(edit.range), case["selection"]);
    assert_eq!(edit.new_text, "holder-name");
    let changed = saved.replacen("titleField: licence-number", "titleField: holder-name", 1);
    check(&changed, &case["editing"]);
}
