use super::*;
use serde_json::json;

#[test]
fn a_pending_session_declaration_keeps_the_live_plan_for_subsequent_edits() {
    let live = json!({"functions": {"draft": {
        "callers": {"page": ["officer"]}, "limits": {"timeout": "2s"},
        "secrets": ["registry-key"]
    }}});
    let edited = json!({"functions": {"draft": {
        "callers": {"page": ["supervisor"]}, "limits": {"timeout": "3s"},
        "secrets": ["replacement-key"]
    }}});
    let first = session_declaration_for_reload(
        &live,
        &edited,
        "live-digest",
        "sha256:edited-digest",
        "synthetic-run",
    );
    assert!(std::ptr::eq(first.build, &live));
    let notice = first.restart.expect("the declaration stays pending");

    // A later code, page or secret-value save presents the same pending
    // service declaration. It must still build against the live plan and keep
    // the exact recovery notice instead of suspending reload.
    let subsequent = session_declaration_for_reload(
        &live,
        &edited,
        "live-digest",
        "sha256:edited-digest",
        "synthetic-run",
    );
    assert!(std::ptr::eq(subsequent.build, &live));
    assert_eq!(subsequent.restart.as_deref(), Some(notice.as_str()));

    let restored_edit = live.clone();
    let restored = session_declaration_for_reload(
        &live,
        &restored_edit,
        "live-digest",
        "sha256:live-digest",
        "synthetic-run",
    );
    assert!(std::ptr::eq(restored.build, &restored_edit));
    assert!(restored.restart.is_none());
}

#[test]
fn declaration_saves_are_not_reload_inputs_but_code_pages_and_secret_values_are() {
    fn snapshot() -> Snapshot {
        let stamp = |length| {
            Some(ChangeStamp {
                inode: 1,
                length,
                updated: (1, 0, 1, 0),
            })
        };
        Snapshot::from([
            (PathBuf::from("dev.yaml"), stamp(1)),
            (PathBuf::from("service.yaml"), stamp(1)),
            (PathBuf::from("functions/draft/index.ts"), stamp(1)),
            (PathBuf::from("web/dist/index.html"), stamp(1)),
            (PathBuf::from("fixture/registry-key"), stamp(1)),
        ])
    }
    let before = snapshot();

    for declaration in ["dev.yaml", "service.yaml"] {
        let mut after = snapshot();
        after
            .get_mut(Path::new(declaration))
            .unwrap()
            .as_mut()
            .unwrap()
            .length = 2;
        assert!(!reload_input_changed(&before, &after));
    }
    for input in [
        "functions/draft/index.ts",
        "web/dist/index.html",
        "fixture/registry-key",
    ] {
        let mut after = snapshot();
        after
            .get_mut(Path::new(input))
            .unwrap()
            .as_mut()
            .unwrap()
            .length = 2;
        assert!(reload_input_changed(&before, &after), "missed {input}");
    }
}

#[test]
fn a_session_declaration_edit_explains_the_restart_and_retained_generation() {
    let before = json!({"functions": {
        "draft": {"limits": {"timeout": "2s"}},
        "old": {}
    }});
    let after = json!({"functions": {
        "draft": {"limits": {"timeout": "3s"}},
        "new": {}
    }});
    let message = session_declaration_restart(
        &before,
        &after,
        "old-digest",
        "sha256:new-digest",
        "synthetic-run",
    )
    .expect("the Session declaration digest changed");
    for expected in [
        "service.yaml",
        "draft limits changed",
        "function new added",
        "function old removed",
        "running preview still serves the previous declarations",
        "rstack dev stop synthetic-run",
        "rstack dev start",
    ] {
        assert!(message.contains(expected), "missing {expected}: {message}");
    }
    assert!(session_declaration_restart(
        &before,
        &before,
        "old-digest",
        "sha256:old-digest",
        "synthetic-run",
    )
    .is_none());
    assert!(session_declaration_restart(
        &before,
        &before,
        "old-digest",
        "sha256:comments-changed",
        "synthetic-run",
    )
    .unwrap()
    .contains("formatting or comments changed"));
}

#[test]
fn function_limits_and_secret_names_reload_but_callers_and_outbound_require_restart() {
    let mut before = json!({"functions":{"draft":{
        "callers":{"page":["officer"]},"limits":{"timeout":"2s"},"secrets":["original"]
    }}});
    let mut after = before.clone();
    after["functions"]["draft"]["limits"]["timeout"] = json!("3s");
    after["functions"]["draft"]["secrets"] = json!(["replacement"]);
    assert_eq!(restart_needed(&before, &after, true), None);
    after["functions"]["draft"]["callers"]["page"] = json!(["supervisor"]);
    assert_eq!(
        restart_needed(&before, &after, true).as_deref(),
        Some("restart needed: draft callers changed")
    );
    after["functions"]["draft"]["callers"] = before["functions"]["draft"]["callers"].clone();
    after["functions"]["draft"]["outbound"] = json!(["fixture.invalid"]);
    assert_eq!(
        restart_needed(&before, &after, true).as_deref(),
        Some("restart needed: draft outbound changed")
    );
    before["functions"] = json!({});
    assert_eq!(
        restart_needed(&before, &after, false).as_deref(),
        Some("restart needed: draft function host changed")
    );
}

#[test]
fn function_additions_reuse_the_existing_host_and_wiring() {
    let before = json!({"functions":{"draft":{"asCaller":["permits"],"connections":["ledger"]}}});
    let mut after = before.clone();
    after["functions"]["check"] = json!({"asCaller":["permits"],"connections":["ledger"]});
    assert_eq!(restart_needed(&before, &after, true), None);
    after["functions"]["check"]["connections"] = json!(["new-database"]);
    assert_eq!(
        restart_needed(&before, &after, true).as_deref(),
        Some("restart needed: check connections changed")
    );
    after["functions"]["check"]["connections"] = json!(["ledger"]);
    after["functions"]["check"]["callers"] = json!({"machine":{}});
    assert_eq!(
        restart_needed(&before, &after, true).as_deref(),
        Some("restart needed: check callers changed")
    );
}

#[test]
fn a_build_failure_reports_only_its_validated_location_and_code() {
    let files = BTreeSet::from([PathBuf::from("functions/draft/index.ts")]);
    let build =
        "Preview TypeScript check failed.\nfunctions/draft/index.ts:7:2 TS1005\nsynthetic secret";
    assert_eq!(
        build_diagnostic(build, &files),
        BuildDiagnostic {
            file: "functions/draft/index.ts".into(),
            line: 7,
            message: "TS1005".into(),
        }
    );
    let diagnostic = build_diagnostic("../synthetic-secret.ts:5:2 TS1005", &files);
    assert_eq!(diagnostic.file, "service.yaml");
    assert!(!diagnostic.message.contains("synthetic-secret"));
}

#[test]
fn status_keeps_the_acknowledged_generation_on_a_failed_build() {
    let root = tempfile::tempdir().unwrap();
    let mut report = json!({"status":"ready"});
    write_state(
        root.path(),
        &WatchState {
            enabled: true,
            attempted: 2,
            restart_needed: None,
            build_error: Some(BuildDiagnostic {
                file: "functions/draft/index.ts".into(),
                line: 7,
                message: "TS1005".into(),
            }),
        },
    )
    .unwrap();
    add_status(root.path(), &mut report).unwrap();
    assert_eq!(report["functionReload"]["generation"], 1);
    assert_eq!(
        report["functionReload"]["buildError"]["file"],
        "functions/draft/index.ts"
    );
    assert_eq!(report["functionReload"]["buildError"]["line"], 7);
    write_state(root.path(), &WatchState::new(true)).unwrap();
    add_status(root.path(), &mut report).unwrap();
    assert_eq!(report["functionReload"]["generation"], 1);
    assert!(report["functionReload"]["buildError"].is_null());
    write_private(
        &root.path().join(RECEIPT),
        br#"{"generation":2,"attempted":3,"lastReload":123,"startupFailed":true}"#,
    )
    .unwrap();
    write_state(
        root.path(),
        &WatchState {
            enabled: true,
            attempted: 3,
            restart_needed: None,
            build_error: None,
        },
    )
    .unwrap();
    add_status(root.path(), &mut report).unwrap();
    assert_eq!(report["functionReload"]["generation"], 2);
    assert_eq!(report["functionReload"]["lastReload"], 123);
    assert!(report["functionReload"]["startupError"]["message"]
        .as_str()
        .unwrap()
        .contains("3"));
}

#[test]
fn no_watch_records_disabled_without_writing_a_generation_pointer() {
    let root = tempfile::tempdir().unwrap();
    let mut report = json!({"status":"ready"});
    write_state(root.path(), &WatchState::new(false)).unwrap();
    add_status(root.path(), &mut report).unwrap();
    assert_eq!(report["functionReload"]["watching"], false);
    assert!(!root.path().join(POINTER).exists());
}

#[test]
fn page_snapshot_ignores_build_output_dependencies_and_editor_files() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path();
    fs::create_dir(project.join("web")).unwrap();
    fs::write(project.join("web/app.ts"), "first").unwrap();
    let scan = || {
        let mut files = Snapshot::new();
        watch_page(
            project,
            Path::new("web"),
            Path::new("web/dist"),
            0,
            &mut 0,
            &mut files,
        )
        .unwrap();
        files
    };
    let initial = scan();
    for path in ["dist", "node_modules", ".cache", "generated"] {
        fs::create_dir(project.join("web").join(path)).unwrap();
        fs::write(project.join("web").join(path).join("index.js"), "ignored").unwrap();
    }
    fs::write(project.join("web/app.ts~"), "temporary").unwrap();
    fs::write(project.join("web/app.tmp"), "temporary").unwrap();
    assert!(scan() == initial);
    fs::write(project.join("web/app.ts"), "replacement").unwrap();
    assert!(scan() != initial);
}
