// SPDX-License-Identifier: Apache-2.0
use super::*;

fn request(operation: Operation, file: &str, line: u32, character: u32) -> Request {
    Request {
        protocol: PROTOCOL.into(),
        scope: "local".into(),
        operation,
        expected_revision: None,
        required_capabilities: vec![],
        position: Some(Cursor {
            file: file.into(),
            version: 3,
            line,
            character,
        }),
        target: None,
    }
}

fn ask(request: &Request, snapshot: &Snapshot) -> Result<Response, Failure> {
    let mut response = Response::new(request, snapshot.basis, String::new());
    query(request, snapshot, &mut response)?;
    Ok(response)
}

#[test]
fn module_impact_bounds_the_total_path_size_and_reports_the_gap() {
    let mut files = vec![File::source(
        "registry.yaml".into(),
        "kind: BRegProject\n",
        3,
    )];
    for i in 0..80 {
        files.push(File::source(
            format!("modules/m{i}/module.yaml"),
            &format!(
                "kind: BRegModule\nid: m{i}\ndependencies: [m{}]\n",
                (i + 1) % 80
            ),
            3,
        ));
    }
    let snapshot = Snapshot {
        selection: "registry.yaml".into(),
        basis: Basis::Editing,
        files,
    };
    let result = ask(
        &request(Operation::Impact, "modules/m0/module.yaml", 1, 4),
        &snapshot,
    )
    .unwrap();
    assert_eq!(result.coverage.status, Status::Partial);
    assert!(result.coverage.reasons.iter().any(|r| r == "truncated"));
    let count = result
        .facts
        .iter()
        .map(|f| f["impactPath"].as_array().unwrap().len())
        .sum::<usize>();
    assert!(count <= MAX_RESULTS && count + result.facts.len() + 2 > MAX_RESULTS);
}

#[test]
fn stale_versions_and_half_surrogate_positions_are_rejected() {
    let entry = "registry.yaml";
    let snapshot = Snapshot {
        selection: entry.into(),
        basis: Basis::Editing,
        files: vec![File::source(entry.into(), "#🗂\r\nkind: BRegProject\n", 3)],
    };
    let mut q = request(Operation::Definition, entry, 0, 2);
    assert!(matches!(ask(&q, &snapshot), Err(Failure::Invalid)));
    q.position.as_mut().unwrap().character = 3;
    q.position.as_mut().unwrap().version = 2;
    assert!(matches!(ask(&q, &snapshot), Err(Failure::Stale)));
}

#[test]
fn name_only_completion_does_not_authorize_navigation() {
    let entry = "document-generation.yaml";
    let source = concat!(
        "kind: DocumentGenerationProject\ndocumentTypes:\n",
        "  - id: note\n    entryFile: templates/note.typ\n"
    );
    let snapshot = Snapshot {
        selection: entry.into(),
        basis: Basis::Editing,
        files: vec![
            File::source(entry.into(), source, 3),
            File {
                path: "templates/note.typ".into(),
                role: Role::Asset,
                content_base64: None,
                sha256: None,
                version: None,
            },
        ],
    };
    let mut q = request(Operation::Completion, entry, 3, 16);
    let result = ask(&q, &snapshot).unwrap();
    assert_eq!(result.completions.len(), 1);
    assert!(result.completions[0].target.is_none());
    q.operation = Operation::Definition;
    assert!(matches!(ask(&q, &snapshot), Err(Failure::Unavailable)));
}

#[test]
fn repeated_bindings_of_one_project_require_the_instance_identity() {
    let entry = "home/registry.yaml";
    let projects = || {
        ["first", "second"]
            .into_iter()
            .map(|instance| Project {
                entry: entry.into(),
                product: "breg".into(),
                instance: Some(instance.into()),
                service: Some("service.yaml".into()),
            })
            .collect::<Vec<_>>()
    };
    let mut files = NativeFiles::default();
    let source = concat!(
        "kind: BRegProject\nrecordTypes:\n  item:\n",
        "    fields: [{id: item-number}]\n    titleField: item-number\n"
    );
    files.sources.insert(entry.into(), source.into());
    let mut q = request(Operation::Definition, entry, 4, 18);
    let mut r = Response::new(&q, Basis::Editing, String::new());
    query_projects(&q, &files, projects(), &mut r).unwrap();
    assert_eq!(r.coverage.status, Status::Ambiguous);
    assert!(r.target.is_none() && r.locations.is_empty());

    q.position = None;
    q.target = Some(Identity {
        project: entry.into(),
        product: "breg".into(),
        instance: Some("second".into()),
        service: Some("service.yaml".into()),
        module: None,
        container: Some("item".into()),
        kind: "field".into(),
        key: "item-number".into(),
    });
    q.operation = Operation::References;
    let mut r = Response::new(&q, Basis::Editing, String::new());
    query_projects(&q, &files, projects(), &mut r).unwrap();
    assert_eq!(r.locations.len(), 1);
    assert_eq!(r.locations[0].target.instance.as_deref(), Some("second"));
    assert_eq!(r.locations[0].range.start.line, 4);
}
