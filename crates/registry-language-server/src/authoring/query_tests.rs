// SPDX-License-Identifier: Apache-2.0

use super::*;

fn request() -> Request {
    serde_json::from_value(json!({
        "protocol":PROTOCOL, "scope":"project-42", "operation":"schema",
        "position":{"file":"registry.yaml","line":0,"character":0,"version":0}
    }))
    .unwrap()
}

fn snapshot() -> Snapshot {
    Snapshot {
        selection: "registry.yaml".into(),
        basis: Basis::Saved,
        files: vec![
            File::source("registry.yaml".into(), "kind: BRegProject\n", 0),
            File::source("modules/first/module.yaml".into(), "# initial\n", 0),
        ],
    }
}

#[test]
fn changed_unopened_dependency_or_lost_permission_withholds_the_whole_result() {
    for revoked in [false, true] {
        let mut calls = 0;
        let answer = disk(&request(), "registry.yaml", |_| {
            calls += 1;
            let mut capture = snapshot();
            if calls == 2 {
                if revoked {
                    return Err(Failure::Unavailable);
                }
                capture.files[1] =
                    File::source("modules/first/module.yaml".into(), "# changed\n", 0);
            }
            Ok(capture)
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(answer.coverage.status, Status::Stale);
        assert!(answer.target.is_none());
        assert!(answer.locations.is_empty());
        assert!(answer.facts.is_empty());
    }
}

#[test]
fn the_file_count_and_size_limits_never_produce_missing_references() {
    let mut big = snapshot();
    big.files.push(File::source(
        "more.yaml".into(),
        &"x".repeat(MAX_FILE_BYTES + 1),
        0,
    ));
    let mut many = snapshot();
    many.files
        .extend((0..MAX_FILES).map(|n| File::source(format!("more/{n}.yaml"), "", 0)));
    for capture in [many, big] {
        let result = query(&request(), capture).unwrap();
        assert_eq!(result.coverage.status, Status::Unavailable);
        assert_eq!(result.coverage.reasons, ["limit"]);
        assert!(result.diagnostics.is_empty());
    }
}

#[test]
fn a_truncated_list_is_partial_even_with_no_unresolved_references() {
    let mut response = Response::new(&request(), Basis::Saved, String::new());
    response.facts = vec![json!({"kind":"test"}); MAX_RESULTS + 1];
    response.finish(&snapshot()).unwrap();
    assert_eq!(response.facts.len(), MAX_RESULTS);
    assert_eq!(response.coverage.status, Status::Partial);
    assert_eq!(response.coverage.reasons, ["truncated"]);
}

#[test]
fn protocol_does_not_guess_a_format_or_fetch_a_modeline() {
    let mut input = snapshot();
    input.files[0] = File::source(
        "registry.yaml".into(),
        "# yaml-language-server: $schema=https://elsewhere.invalid/private\napiVersion: unknown\n",
        0,
    );
    let answer = query(&request(), input).unwrap();
    assert!(answer.facts.is_empty());
    assert_eq!(answer.coverage.status, Status::Unavailable);
}

#[test]
fn keys_and_constraints_come_from_the_bundled_schema() {
    let mut input = snapshot();
    input.files[0] = File::source(
        "registry.yaml".into(),
        include_str!("../../tests/fixtures/authoring/licences/registry.yaml"),
        0,
    );
    let mut req = request();
    req.position.as_mut().unwrap().line = 52;
    req.position.as_mut().unwrap().character = 17;
    let output = query(&req, input).unwrap();
    let fact = &output.facts[0];
    assert_eq!(fact["property"], "minimumLength");
    assert_eq!(fact["schema"]["type"], "integer");
    assert_eq!(fact["schema"]["minimum"], 1);
    assert_eq!(
        fact["schema"]["description"],
        "Minimum number of characters in each named text equality term."
    );
    assert!(!fact.to_string().contains("licence-number"));
}

#[test]
fn raw_columns_include_a_leading_bom_and_two_units_for_an_astral_character() {
    use crate::yaml::SourceMap;
    let text = "\u{feff}name: first  \r\nlabel: second\nfields: [🌿, item]  \r\n";
    let mut capture = snapshot();
    capture.files[0] = File::source("registry.yaml".into(), text, 0);
    let map = SourceMap::new(text);
    for (token, line, character) in [("name", 0, 1), ("first", 0, 7), ("item", 2, 13)] {
        let point = map.position(text.find(token).unwrap());
        assert_eq!((point.line, point.character), (line, character));
        let cursor = Cursor {
            file: "registry.yaml".into(),
            version: 0,
            line,
            character,
        };
        cursor.check(&capture).unwrap();
    }
    for (line, character) in [(2, 10), (1, 14), (0, 15)] {
        let cursor = Cursor {
            file: "registry.yaml".into(),
            version: 0,
            line,
            character,
        };
        assert_eq!(cursor.check(&capture), Err(Failure::Invalid));
    }
}

#[test]
fn a_provider_cannot_attach_a_hidden_destination_to_a_result() {
    let mut result = Response::new(&request(), Basis::Saved, "abc".into());
    let case: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/authoring-v1.json")).unwrap();
    let target: Identity = serde_json::from_value(case["target"].clone()).unwrap();
    result.target = Some(target);
    assert_eq!(result.finish(&snapshot()), Err(Failure::Unavailable));
}

#[test]
fn a_provider_range_must_match_real_source_boundaries() {
    use tower_lsp_server::ls_types::{Position, Range};
    let mut capture = snapshot();
    capture.files[0] = File::source("registry.yaml".into(), "a🌿b\r\nnext\n", 0);
    for (start, end, valid) in [
        (1, 3, true),
        (1, 2, false),
        (2, 3, false),
        (3, 1, false),
        (3, 5, false),
    ] {
        let mut response = Response::new(&request(), Basis::Saved, "abc".into());
        response.completions.push(Completion {
            label: "item".into(),
            insert_text: "item".into(),
            target: None,
            provider: "native".into(),
            range: Range::new(Position::new(0, start), Position::new(0, end)),
        });
        assert_eq!(response.finish(&capture).is_ok(), valid, "{start}..{end}");
    }
}

#[test]
fn unavailable_answers_or_ambiguous_destinations_cannot_authorize_a_jump() {
    use tower_lsp_server::ls_types::Range;
    let case: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/authoring-v1.json")).unwrap();
    let mut target: Identity = serde_json::from_value(case["target"].clone()).unwrap();
    target.project = "registry.yaml".into();
    target.service = None;
    target.instance = None;
    for status in [Status::Ambiguous, Status::Unavailable, Status::Stale] {
        let mut response = Response::new(&request(), Basis::Saved, "abc".into());
        response.coverage.status = status;
        response.target = Some(target.clone());
        response.locations.push(Location {
            file: "registry.yaml".into(),
            range: Range::default(),
            target: target.clone(),
            provider: "native".into(),
            relationship: "definition".into(),
        });
        response.completions.push(Completion {
            label: "field".into(),
            insert_text: "field".into(),
            target: Some(target.clone()),
            provider: "native".into(),
            range: Range::default(),
        });
        response.finish(&snapshot()).unwrap();
        assert!(response.locations.is_empty());
        assert!(response.target.is_none());
        if status == Status::Ambiguous {
            assert!(response.completions[0].target.is_none());
        } else {
            assert!(response.completions.is_empty());
        }
    }
}

#[test]
fn a_standalone_capture_cannot_return_another_authorized_projects_identity() {
    let case: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/authoring-v1.json")).unwrap();
    let mut target: Identity = serde_json::from_value(case["target"].clone()).unwrap();
    let mut input = snapshot();
    input.files.push(File::source(
        target.project.clone(),
        "kind: BRegProject\n",
        0,
    ));
    target.service = None;
    target.instance = None;
    let mut answer = Response::new(&request(), Basis::Saved, "test".into());
    answer.target = Some(target);
    assert_eq!(answer.finish(&input), Err(Failure::Unavailable));
}

#[test]
fn standalone_and_service_questions_cannot_claim_a_different_service() {
    let case: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/authoring-v1.json")).unwrap();
    let mut target: Identity = serde_json::from_value(case["target"].clone()).unwrap();
    let mut input = snapshot();
    input.files.push(File::source(
        target.project.clone(),
        "kind: BRegProject\n",
        0,
    ));
    input.files.push(File::source(
        "service.yaml".into(),
        "kind: RStackService\n",
        0,
    ));
    let mut req = request();
    req.operation = Operation::Definition;
    req.position = None;
    for entry in ["registry.yaml", "service.yaml"] {
        input.selection = entry.into();
        target.service = Some("elsewhere/service.yaml".into());
        req.target = Some(target.clone());
        assert_eq!(req.check_target(&input), Err(Failure::Unavailable));
    }
    target.service = Some(input.selection.clone());
    req.target = Some(target);
    assert_eq!(req.check_target(&input), Ok(()));
}

/// The entry's file name decides the product before any provider reads it.
#[test]
fn a_project_without_native_references_answers_unavailable_with_nothing_in_it() {
    for (entry, text) in [
        ("documents.yaml", "kind: DocumentsProject\n"),
        ("adapter.yaml", "kind: AdapterProject\n"),
        ("project.yaml", "kind: AdapterProject\n"),
        ("project.yaml", "kind: Manifest\n"),
    ] {
        let mut request = request();
        request.operation = Operation::Definition;
        request.position = Some(Cursor {
            file: entry.into(),
            line: 0,
            character: 0,
            version: 0,
        });
        let capture = Snapshot {
            selection: entry.into(),
            basis: Basis::Saved,
            files: vec![File::source(entry.into(), text, 0)],
        };
        let answer = query(&request, capture).unwrap();
        assert_eq!(answer.coverage.status, Status::Unavailable, "{entry}");
        assert!(!answer.coverage.reasons.is_empty(), "{entry}");
        assert!(answer.enabled.is_empty() && answer.target.is_none());
        assert!(answer.locations.is_empty() && answer.facts.is_empty());
    }
}
