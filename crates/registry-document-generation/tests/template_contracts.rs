// SPDX-License-Identifier: Apache-2.0

//! Public CLI contract for deterministic template exports.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .args(arguments)
        .output()
        .expect("registry-document-generation runs")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("temporary path is UTF-8")
}

fn success(arguments: &[&str]) {
    let output = run(arguments);
    assert!(
        output.status.success(),
        "{arguments:?}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn generate_templates_describes_each_document_type_of_a_bundle_and_of_its_package() {
    let temporary = tempfile::tempdir().unwrap();
    let at = |name: &str| temporary.path().join(name);
    let (bundle, package) = (at("bundle"), at("package"));
    success(&["init", text(&bundle), "--labels", "fr,en"]);
    success(&[
        "generate",
        "templates",
        text(&bundle),
        "--output",
        text(&at("one.json")),
    ]);
    let bytes = std::fs::read(at("one.json")).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));

    let export: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        export["apiVersion"],
        "id.registrystack.org/formats/document-generation/template-contracts/v1"
    );
    assert_eq!(export["kind"], "DocumentGenerationTemplateContracts");
    let [template] = export["templates"].as_array().unwrap().as_slice() else {
        panic!("the starter has one document type")
    };
    assert_eq!(template["locales"], json!(["en", "fr"]));
    let schema = std::fs::read_dir(bundle.join("schemas"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let authored: Value = serde_json::from_slice(&std::fs::read(schema).unwrap()).unwrap();
    assert_eq!(template["dataSchema"], authored);
    assert_eq!(template["version"], "1");

    // The package that a deployment serves gives the same export.
    success(&[
        "package",
        "--bundle",
        text(&bundle),
        "--output",
        text(&package),
    ]);
    success(&[
        "generate",
        "templates",
        text(&package),
        "--output",
        text(&at("two.json")),
    ]);
    assert_eq!(bytes, std::fs::read(at("two.json")).unwrap());
}

#[test]
fn generate_templates_answers_in_the_report_format_of_the_other_commands() {
    let temporary = tempfile::tempdir().unwrap();
    let (bundle, output) = (
        temporary.path().join("bundle"),
        temporary.path().join("out.json"),
    );
    success(&["init", text(&bundle)]);
    let arguments = [
        "generate",
        "templates",
        "--format",
        "json",
        "--output",
        text(&output),
        text(&bundle),
    ];
    let written = run(&arguments);
    assert!(written.status.success(), "{written:?}");
    let report: Value = serde_json::from_slice(&written.stdout).unwrap();
    assert_eq!(
        report,
        json!({
            "ok": true,
            "command": "generate templates",
            "status": "complete",
            "apiVersion": "id.registrystack.org/formats/document-generation/ctl-report/v1alpha1",
            "kind": "DocumentGenerationCtlReport",
            "output": output,
            "templates": 1,
        })
    );
    // A second run is refused, and the refusal is a JSON document too.
    let refused = run(&arguments);
    assert!(!refused.status.success());
    let problem: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(problem["detail"].is_string(), "{problem}");
}

#[test]
fn generate_templates_never_overwrites() {
    let temporary = tempfile::tempdir().unwrap();
    let (bundle, output) = (
        temporary.path().join("bundle"),
        temporary.path().join("out.json"),
    );
    success(&["init", text(&bundle)]);
    std::fs::write(&output, b"keep this").unwrap();
    let refused = run(&[
        "generate",
        "templates",
        text(&bundle),
        "--output",
        text(&output),
    ]);
    assert!(!refused.status.success());
    assert_eq!(std::fs::read(&output).unwrap(), b"keep this");
}

#[test]
fn the_published_example_is_the_export_of_the_receipt_bundle() {
    let temporary = tempfile::tempdir().unwrap();
    let output = temporary.path().join("receipt.json");
    let product = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/document-generation");
    success(&[
        "generate",
        "templates",
        text(&product.join("bundles/receipt")),
        "--output",
        text(&output),
    ]);
    assert_eq!(
        std::fs::read(output).unwrap(),
        std::fs::read(product.join("examples/template-contracts/receipt.json")).unwrap()
    );
}
