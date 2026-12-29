// SPDX-License-Identifier: Apache-2.0
use super::super::*;
use super::annotate;
use crate::yaml::SourceMap;

fn answer(project: &str, text: &str, needle: &str) -> (Snapshot, Response) {
    let at = SourceMap::new(text).position(text.find(needle).unwrap());
    let request = Request {
        protocol: "registry-authoring/v1".into(),
        scope: "test".into(),
        operation: Operation::Definition,
        expected_revision: None,
        required_capabilities: vec![],
        target: None,
        position: Some(Cursor {
            file: project.into(),
            line: at.line,
            character: at.character,
            version: 1,
        }),
    };
    let snapshot = Snapshot {
        selection: project.into(),
        basis: Basis::Editing,
        files: vec![File::source(project.into(), text, 1)],
    };
    let response = Response::new(&request, snapshot.basis, "test".into());
    (snapshot, response)
}

const MAIL: &str = r#"apiVersion: id.registrystack.org/formats/notifications/project/v1alpha1
kind: NotificationsProject
templates: [{id: note, version: '1'}, {id: note, version: '2'}]
accessProfiles: {reader: {templates: [note]}}
"#;
const PRINT: &str = r#"apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1
kind: DocumentGenerationProject
documentTypes: [{id: note, version: 3, entryFile: templates/note.typ}]
"#;
const REVIEW: &str = r#"apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
reviewPolicies: {note: {version: '4'}}
"#;
const EVIDENCE: &str = r#"apiVersion: id.registrystack.org/formats/evidence/project/v1alpha1
kind: EvidenceProject
derivations: {note: {interface: assertion-derive/v1, source: functions/note.rhai}}
"#;

#[test]
fn version_facts_belong_to_the_selected_owner_and_declaration_only() {
    for (project, text, needle, product, expected) in [
        (
            "mail/notifications.yaml",
            MAIL,
            "note, version: '2'",
            "notifications",
            "2",
        ),
        (
            "print/document-generation.yaml",
            PRINT,
            "templates/note.typ",
            "document-generation",
            "3",
        ),
        ("casework.yaml", REVIEW, "note", "casework", "4"),
        (
            "evidence.yaml",
            EVIDENCE,
            "note",
            "evidence",
            "assertion-derive/v1",
        ),
    ] {
        let (snapshot, mut response) = answer(project, text, needle);
        response.target = Some(Identity {
            project: project.into(),
            product: product.into(),
            instance: None,
            service: None,
            module: None,
            container: None,
            kind: "declaration".into(),
            key: "note".into(),
        });
        annotate(&snapshot, &mut response).unwrap();
        assert_eq!(response.facts.len(), 1, "{project}");
        let fact = &response.facts[0];
        assert_eq!(fact["product"], product);
        assert_eq!(fact["version"], expected);
        assert_eq!(fact["key"], "note");
        if product == "document-generation" {
            assert_eq!(fact["mediaType"], "application/pdf");
        }
    }
}

const UNSUPPORTED: [(&str, &str); 2] = [
    ("documents.yaml", "kind: DocumentsProject"),
    ("project.yaml", "kind: AdapterProject"),
];

#[test]
fn unsupported_projects_have_no_inferred_links() {
    for (project, text) in UNSUPPORTED {
        let (snapshot, mut response) = answer(project, text, "kind");
        annotate(&snapshot, &mut response).unwrap();
        assert_eq!(response.coverage.status, Status::Unavailable);
        assert!(!response.coverage.reasons.is_empty());
        assert!(response.locations.is_empty());
    }
}

fn mail(needle: &str) -> (Snapshot, Response) {
    let project = "mail/notifications.yaml";
    let (snapshot, mut response) = answer(project, MAIL, needle);
    let target = Identity {
        product: "notifications".into(),
        project: project.into(),
        instance: None,
        service: None,
        module: None,
        container: None,
        kind: "template".into(),
        key: "note".into(),
    };
    response.target = Some(target.clone());
    let offset = MAIL.find("note").unwrap();
    response.locations.push(Location {
        file: project.into(),
        range: SourceMap::new(MAIL).range(offset, offset + 4),
        provider: "native".into(),
        relationship: "definition".into(),
        target,
    });
    (snapshot, response)
}

#[test]
fn an_unversioned_profile_does_not_name_the_first_shipped_version() {
    let (snapshot, mut response) = mail("note]");
    annotate(&snapshot, &mut response).unwrap();
    assert_eq!(response.coverage.status, Status::Ambiguous);
    assert!(
        response.locations.is_empty() && response.target.is_none() && response.facts.is_empty()
    );
}

#[test]
fn channel_is_disclosed_only_for_matching_admitted_template_metadata() {
    let (mut snapshot, mut response) = mail("note, version: '2'");
    response.locations.clear();
    let metadata = r#"apiVersion: id.registrystack.org/formats/notifications/template/v1alpha1
kind: NotificationsTemplate
channel: email
"#;
    for v in ["1", "2"] {
        snapshot.files.push(File::source(
            format!("mail/templates/note/{v}/template.yaml"),
            metadata,
            1,
        ));
    }
    snapshot.files[2].role = Role::Asset;
    annotate(&snapshot, &mut response).unwrap();
    assert!(response.facts[0].get("channel").is_none());
    response.facts.clear();
    snapshot.files[2].role = Role::Source;
    annotate(&snapshot, &mut response).unwrap();
    assert_eq!(response.facts[0]["channel"], "email");
    assert_eq!(response.facts[0]["version"], "2");
}

#[test]
fn a_family_identity_without_a_version_does_not_select_the_first_location() {
    let (snapshot, mut response) = mail("note]");
    response.position = None;
    annotate(&snapshot, &mut response).unwrap();
    assert_eq!(response.coverage.status, Status::Ambiguous);
    assert!(
        response.locations.is_empty() && response.target.is_none() && response.facts.is_empty()
    );
}

#[test]
fn unsupported_selections_clear_preexisting_navigation() {
    for (project, text) in UNSUPPORTED {
        let (mut snapshot, mut response) = mail("note]");
        snapshot.selection = project.into();
        snapshot.files.push(File::source(project.into(), text, 1));
        annotate(&snapshot, &mut response).unwrap();
        assert_eq!(response.coverage.status, Status::Unavailable);
        assert!(response.locations.is_empty() && response.target.is_none());
    }
}

#[test]
fn a_notifications_keyed_map_is_not_a_template_sequence() {
    let (mut snapshot, mut response) = mail("note]");
    let input = r#"apiVersion: id.registrystack.org/formats/notifications/project/v1alpha1
kind: NotificationsProject
templates: {note: {version: '1'}}
"#;
    snapshot.files[0] = File::source(snapshot.selection.clone(), input, 1);
    response.position.as_mut().unwrap().line = 2;
    response.position.as_mut().unwrap().character = 12;
    annotate(&snapshot, &mut response).unwrap();
    assert!(response.facts.is_empty());
}

#[test]
fn another_explicitly_marked_project_keeps_its_own_navigation() {
    let (mut snapshot, mut response) = mail("note, version: '2'");
    snapshot.selection = "project.yaml".into();
    snapshot
        .files
        .push(File::source("project.yaml".into(), "kind: Manifest", 1));
    annotate(&snapshot, &mut response).unwrap();
    assert!(response.target.is_some());
}
