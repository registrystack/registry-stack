// SPDX-License-Identifier: Apache-2.0
//! Resolve native owner names and document versions over the existing editor index.
#[path = "support/normalized.rs"]
mod normalized;
mod support;
use registry_language_server::{ProductKind, ProjectIndex, SymbolKind};
use serde_json::json;
use support::{
    file,
    lsp::{uri, LspSession},
    without_cursors, EvidenceProject as Project,
};

const MAIL: &str = r#"apiVersion: id.registrystack.org/formats/notifications/project/v1alpha1
kind: NotificationsProject
project: {id: messages, version: "9"}
templates:
  - {id: <|old|>note, version: "<|old-version|>1"}
  - {id: <|new|>note, version: "<|new-version|>2"}
accessProfiles:
  notices: {templates: [<|use|>note]}
"#;

const TEMPLATE: &str = r#"apiVersion: id.registrystack.org/formats/notifications/template/v1alpha1
kind: NotificationsTemplate
channel: email
locales: [en]
parts: [<|part|>text]
"#;

const PDF: &str = r#"apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1
kind: DocumentGenerationProject
project: {id: print, version: "8"}
documentTypes:
  - id: note
    version: <|version|>3
    entryFile: <|entry|>templates/note.typ
    schemaFile: <|schema|>schemas/note.json
    labels: [<|locale|>en]
"#;

fn version(
    project: &Project,
    kind: ProductKind,
    source: &str,
    mark: &str,
    value: &str,
    label: &'static str,
) {
    let index = ProjectIndex::load_product(project.root(), kind).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let target = project.cursor(source, mark);
    let item = index
        .symbols()
        .iter()
        .find(|s| s.location.range.start == target && s.location.path == project.path(source))
        .expect("version at its own token");
    assert_eq!(item.name, value);
    assert_eq!(item.container_name.as_deref(), Some("note"));
    assert_eq!(item.kind, SymbolKind::Product(kind, label));
}

#[tokio::test]
async fn same_named_email_and_pdf_resolve_to_their_own_version_and_governed_files() {
    let mail = Project::new(&[
        file("notifications.yaml", MAIL),
        file("templates/note/1/template.yaml", TEMPLATE),
        file("templates/note/1/en/text.j2", "old body"),
        file("templates/note/2/template.yaml", TEMPLATE),
        file("templates/note/2/en/text.j2", "new body"),
    ]);
    let print = Project::new(&[
        file("document-generation.yaml", PDF),
        file("templates/note.typ", "uninterpreted"),
        file("schemas/note.json", "{}"),
        file("labels/en.yaml", "title: Note"),
    ]);
    for (p, k, file, marker, v, label) in [
        (
            &mail,
            ProductKind::Notifications,
            "notifications.yaml",
            "old-version",
            "1",
            "Notifications template version",
        ),
        (
            &mail,
            ProductKind::Notifications,
            "notifications.yaml",
            "new-version",
            "2",
            "Notifications template version",
        ),
        (
            &print,
            ProductKind::DocumentGeneration,
            "document-generation.yaml",
            "version",
            "3",
            "document version",
        ),
    ] {
        version(p, k, file, marker, v, label);
    }

    for (p, file, input, mark, to) in [
        (
            &mail,
            "notifications.yaml",
            MAIL,
            "old",
            "templates/note/1/template.yaml",
        ),
        (
            &mail,
            "notifications.yaml",
            MAIL,
            "new",
            "templates/note/2/template.yaml",
        ),
        (
            &mail,
            "templates/note/2/template.yaml",
            TEMPLATE,
            "part",
            "templates/note/2/en/text.j2",
        ),
        (
            &print,
            "document-generation.yaml",
            PDF,
            "entry",
            "templates/note.typ",
        ),
        (
            &print,
            "document-generation.yaml",
            PDF,
            "schema",
            "schemas/note.json",
        ),
        (
            &print,
            "document-generation.yaml",
            PDF,
            "locale",
            "labels/en.yaml",
        ),
    ] {
        let mut session = LspSession::start();
        session.initialize(p.root()).await;
        let path = p.path(file);
        session.open(&path, &without_cursors(input), 1).await;
        let result = session
            .request(
                "textDocument/definition",
                json!({
                    "textDocument":{"uri":uri(&path)}, "position": p.cursor(file,mark)
                }),
            )
            .await;
        assert_eq!(result.as_array().unwrap().len(), 1);
        assert_eq!(result[0]["uri"], uri(&p.path(to)));
    }
}

#[test]
fn a_policy_and_a_derivation_with_the_same_name_remain_owned_by_their_projects() {
    let contract = r#"apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project: {id: review, version: "1"}
reviewPolicies:
  <|policy|>note: {version: "<|version|>4"}
trustedProducers:
  desk: {reviewPolicies: [<|use|>note]}
"#;
    let office = Project::new(&[file("casework.yaml", contract)]);
    version(
        &office,
        ProductKind::Casework,
        "casework.yaml",
        "version",
        "4",
        "Casework review policy version",
    );
    let policy = ProjectIndex::load_product(office.root(), ProductKind::Casework).unwrap();
    let path = office.path("casework.yaml");
    let at = office.cursor("casework.yaml", "use");
    let target = &policy.definitions_at(&path, at)[0];
    assert_eq!(target.range.start, office.cursor("casework.yaml", "policy"));
    assert_eq!(
        policy.references_at(&path, target.range.start, false)[0]
            .range
            .start,
        at
    );

    let evidence = normalized::SOURCE.replace("derive-status", "note");
    let project = normalized::Project::new(&evidence);
    let path = project.path("evidence.yaml");
    let at = normalized::after(&evidence, "derive: {derivation: ");
    let index = project.index();
    let target = &index.definitions_at(&path, at)[0];
    assert_eq!(target.path, path);
    assert_eq!(
        target.range.start,
        normalized::at(&evidence, "note: {interface")
    );
    assert_eq!(
        index.references_at(&path, target.range.start, false)[0]
            .range
            .start,
        at
    );
    assert_eq!(
        index.definitions_at(&path, project.at("evidence.yaml", normalized::DERIVE))[0].path,
        project.path(normalized::DERIVE)
    );
}
