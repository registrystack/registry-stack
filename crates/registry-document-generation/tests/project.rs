//! The authored project envelope and its single supported vocabulary.

use registry_document_generation::manifest::Manifest;

const PROJECT: &str = "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: notices\n  version: '2026.1'\n  label: Public notices\n  description: Governed printable notices\ndocumentTypes:\n  - id: notice\n    version: 1\n    entryFile: templates/notice.typ\n";

#[test]
fn reads_project_identity_and_document_types() {
    let project = Manifest::parse(PROJECT.as_bytes()).expect("project is accepted");
    let value = serde_json::to_value(project).expect("project serializes");
    assert_eq!(value["project"]["id"], "notices");
    assert_eq!(value["project"]["version"], "2026.1");
    assert_eq!(value["documentTypes"][0]["id"], "notice");
}

#[test]
fn refuses_bundle_members_as_unknown_keys() {
    for (key, member) in [
        ("bundleVersion", "bundleVersion: 1\n"),
        ("documents", "documents: []\n"),
    ] {
        let input = format!("{PROJECT}{member}");
        let problem = Manifest::parse(input.as_bytes()).expect_err("old member is refused");
        assert!(
            problem.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "config.unknown-key" && diagnostic.path == format!("/{key}")
            }),
            "{problem:?}"
        );
    }
}

#[test]
fn refuses_the_bundle_envelope() {
    for (input, code) in [
        (
            PROJECT.replace("DocumentGenerationProject", "DocumentGenerationBundle"),
            "config.wrong-kind",
        ),
        (
            PROJECT.replace(
                "document-generation/project/",
                "document-generation/bundle/",
            ),
            "config.unsupported-api-version",
        ),
    ] {
        let problem = Manifest::parse(input.as_bytes()).expect_err("old envelope is refused");
        assert_eq!(problem.diagnostics[0].code, code);
    }
}
