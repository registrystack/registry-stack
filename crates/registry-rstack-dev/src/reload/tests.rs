use super::*;
use serde_json::json;

#[test]
fn a_readable_malformed_declaration_keeps_its_digest_for_the_pinned_plan() {
    let project = tempfile::tempdir().unwrap();
    fs::write(
        project.path().join("service.yaml"),
        "apiVersion: [malformed\n",
    )
    .unwrap();
    let (bytes, digest) = read_authored_bytes(project.path(), "service.yaml").unwrap();
    assert!(digest.starts_with("sha256:"));
    assert!(parse_authored("service.yaml", &bytes).is_err());
    assert!(session_declaration_pending("live-digest", &digest));
}

#[test]
fn restoring_a_declaration_only_clears_its_own_diagnostic() {
    let declaration = BuildDiagnostic {
        file: "service.yaml".into(),
        line: 2,
        message: "yaml.flow-sequence.unclosed".into(),
    };
    let build = BuildDiagnostic {
        file: "functions/draft/index.ts".into(),
        line: 7,
        message: "TS1005".into(),
    };
    assert_eq!(
        reload_diagnostic(None, Some(&declaration)),
        Some(declaration.clone())
    );
    assert_eq!(
        reload_diagnostic(Some(&build), Some(&declaration)),
        Some(build.clone())
    );
    assert_eq!(reload_diagnostic(Some(&build), None), Some(build));
    assert_eq!(reload_diagnostic(None, None), None);
}

#[test]
fn status_reports_a_pending_restart_and_its_current_diagnostic_together() {
    let root = tempfile::tempdir().unwrap();
    let mut report = json!({"status":"ready"});
    write_state(
        root.path(),
        &WatchState {
            enabled: true,
            attempted: 1,
            restart_needed: Some(invalid_session_declaration_restart("synthetic-run")),
            build_error: Some(BuildDiagnostic {
                file: "service.yaml".into(),
                line: 2,
                message: "yaml.flow-sequence.unclosed".into(),
            }),
            session: None,
        },
    )
    .unwrap();
    add_status(root.path(), &mut report).unwrap();
    assert!(report["functionReload"]["restartNeeded"]
        .as_str()
        .unwrap()
        .contains("service.yaml is invalid"));
    assert_eq!(
        report["functionReload"]["buildError"]["message"],
        "yaml.flow-sequence.unclosed"
    );
}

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
    assert!(std::ptr::eq(
        service_for_reload(&live, Some(&edited), true),
        &live
    ));
    let notice = session_declaration_restart(
        &live,
        &edited,
        "live-digest",
        "sha256:edited-digest",
        "synthetic-run",
    )
    .expect("the declaration stays pending");

    // A later code, page or secret-value save presents the same pending
    // service declaration. It must still build against the live plan and keep
    // the exact recovery notice instead of suspending reload.
    let subsequent = session_declaration_restart(
        &live,
        &edited,
        "live-digest",
        "sha256:edited-digest",
        "synthetic-run",
    );
    assert!(std::ptr::eq(service_for_reload(&live, None, true), &live));
    assert_eq!(subsequent.as_deref(), Some(notice.as_str()));

    let restored_edit = live.clone();
    let restored = session_declaration_restart(
        &live,
        &restored_edit,
        "live-digest",
        "sha256:live-digest",
        "synthetic-run",
    );
    assert!(std::ptr::eq(
        service_for_reload(&live, Some(&restored_edit), false),
        &restored_edit
    ));
    assert!(restored.is_none());
}

#[test]
fn malformed_session_declarations_have_a_safe_restart_notice() {
    let message = invalid_session_declaration_restart("synthetic-run");
    assert!(message.contains("service.yaml is invalid"));
    assert!(message
        .contains("Correct the syntax or restore the checked service.yaml before restarting"));
    assert!(message.contains("running preview still serves the previous declarations"));
    assert!(message.contains("rstack dev stop synthetic-run"));
    assert!(message.contains("rstack dev start"));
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
        assert!(!reload_input_changed(&before, &after, None));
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
        assert!(
            reload_input_changed(&before, &after, None),
            "missed {input}"
        );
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
    assert_eq!(
        build_diagnostic("functions/draft/index.ts:11:6 TS18046", &files),
        BuildDiagnostic {
            file: "functions/draft/index.ts".into(),
            line: 11,
            message: "TS18046".into(),
        }
    );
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
            session: None,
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
            session: None,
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
fn status_reports_the_rebound_session_and_generation_together() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("session-runtime-5.yaml");
    write_state(
        root.path(),
        &WatchState {
            attempted: 5,
            session: Some(SessionActivation {
                generation: 5,
                runtime_config: runtime.clone(),
                activated_at: 300,
                unsandboxed_functions: false,
            }),
            ..WatchState::new(true)
        },
    )
    .unwrap();
    write_private(
        &root.path().join(RECEIPT),
        br#"{"generation":4,"attempted":4,"lastReload":299,"startupFailed":false}"#,
    )
    .unwrap();
    let mut report =
        json!({"status":"ready", "runtimeConfigs":{"session":"original-session.yaml"}});
    add_status(root.path(), &mut report).unwrap();
    assert_eq!(report["runtimeConfigs"]["session"], json!(runtime));
    assert_eq!(report["functionReload"]["generation"], 5);
    assert_eq!(report["functionReload"]["lastReload"], 300);
}

#[test]
fn a_post_build_scan_error_keeps_watching_and_retries_the_candidate() {
    use crate::preview::{self, Build, BuildPlan};
    use std::os::unix::fs::symlink;
    use std::sync::{atomic::AtomicBool, Arc};

    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let root = scratch.path().join("run");
    let registry = project.join("registry");
    let code = project.join("functions/draft/index.ts");
    let helper = project.join("build-fixture.sh");
    fs::create_dir_all(code.parent().unwrap()).unwrap();
    fs::create_dir(&registry).unwrap();
    crate::private_directory(&root).unwrap();
    fs::write(&code, "initial function").unwrap();
    fs::write(
        &helper,
        "#!/usr/bin/env bash\nset -euo pipefail\n/bin/mkdir \"$3\"\nprintf '%s' '[\"imports/input.ts\"]' > \"$3/function-inputs.json\"\n",
    )
    .unwrap();
    fs::write(
        project.join("dev.yaml"),
        "issuer: run\npreview: {actor: tester, page: /, breg: {}}\n",
    )
    .unwrap();
    let service = project.join("service.yaml");
    fs::write(&service, "functions: {draft: {}}\n").unwrap();
    let (_, dev_digest) = read_authored_bytes(&project, "dev.yaml").unwrap();
    let (_, service_digest) = read_authored_bytes(&project, "service.yaml").unwrap();
    let mut plan = serde_json::to_value(BuildPlan::serving(&["draft"], &[])).unwrap();
    plan["product"]["project"] = json!(registry);
    plan["ui"] = json!({"project": project.join("web"), "output": project.join("web/dist")});
    plan["declarationDigest"] = json!(service_digest.strip_prefix("sha256:").unwrap());
    let mut input: RunInput = serde_json::from_value(json!({
        "run_id": "0123456789abcdef0123456789abcdef", "project": project,
        "ttl_seconds": 300, "application_node": "/bin/bash", "session_binary": "/bin/true",
        "plan": {"issuer": "run", "products": [
            {"product": "breg", "project": "registry", "audience": "registry"}
        ], "people": {}, "journeyFile": "dev-journeys.yaml"},
        "schema_people": [], "casework_principals": {},
        "binaries": {"breg": {"runtime": "/bin/true", "tool": "/bin/true"}}
    }))
    .unwrap();
    input.authored_digests = Some(plan::AuthoredDigests {
        dev: dev_digest,
        service: Some(service_digest),
        preview_native: Some(preview::native_source_digest(&registry).unwrap()),
        preview_projects: BTreeMap::new(),
    });
    input.preview = Some(Build {
        helper,
        plan: serde_json::from_value(plan).unwrap(),
    });
    let input = Arc::new(input);
    let stop = AtomicBool::new(false);
    let mut products = ProductRunner::new(Arc::clone(&input), &root, &stop).unwrap();
    products.capture_preview_project().unwrap();
    let mut watcher = Watcher::start(&root, &input).unwrap().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut poll = |watcher: &mut Watcher| {
        watcher.next_poll = Instant::now();
        watcher.poll(&input, &mut products, None, deadline)
    };

    // The pinned declaration still serves while function code can be rebuilt.
    // The new import is discovered in the artifact, after the first scan.
    fs::write(
        &service,
        "# Pending formatting edit\nfunctions: {draft: {}}\n",
    )
    .unwrap();
    fs::write(&code, "first updated function").unwrap();
    symlink("imports", project.join("imports")).unwrap();
    let outcome = poll(&mut watcher);
    assert!(root.join("generation-2/function-inputs.json").is_file());
    assert!(
        outcome.is_ok(),
        "watcher returned a fatal error: {outcome:?}"
    );
    assert!(watcher.pending.is_none());
    let failure: Value = read_json(&root.join(POINTER), 1024).unwrap();
    assert_eq!(failure["generation"], 2);
    assert_eq!(
        failure["error"]["message"],
        "Cannot read watched preview inputs."
    );
    let mut report = json!({"status": "ready"});
    add_status(&root, &mut report).unwrap();
    assert_eq!(report["functionReload"]["generation"], 1);
    assert_eq!(report["functionReload"]["watching"], true);

    fs::rename(
        project.join("imports"),
        scratch.path().join("transient-loop"),
    )
    .unwrap();
    fs::create_dir(project.join("imports")).unwrap();
    // Recovery can retry the failed candidate without a further save.
    poll(&mut watcher).unwrap();
    let candidate: Value = read_json(&root.join(POINTER), 1024).unwrap();
    assert_eq!(candidate, json!({"generation": 3}));
    write_private(
        &root.join(RECEIPT),
        br#"{"generation":3,"attempted":3,"lastReload":123,"startupFailed":false}"#,
    )
    .unwrap();
    poll(&mut watcher).unwrap();
    add_status(&root, &mut report).unwrap();
    assert_eq!(report["functionReload"]["generation"], 3);
    assert_eq!(report["functionReload"]["buildError"], Value::Null);

    fs::write(&code, "a later valid function save").unwrap();
    poll(&mut watcher).unwrap();
    let later: Value = read_json(&root.join(POINTER), 1024).unwrap();
    assert_eq!(later, json!({"generation": 4}));
}

#[test]
fn failed_first_function_attempts_skip_their_staged_directory_without_a_pointer() {
    let root = tempfile::tempdir().unwrap();
    let live = root.path().join("application-preview");
    fs::create_dir(&live).unwrap();
    let mut watcher = Watcher {
        root: root.path().to_owned(),
        dev: json!({}),
        service: json!({}),
        host: false,
        page: None,
        state: WatchState::new(true),
        build_error: None,
        declaration_error: None,
        inputs: BTreeSet::new(),
        secrets: BTreeSet::new(),
        session_file: None,
        snapshot: BTreeMap::new(),
        pending: None,
        session_plan: None,
        refused_declaration: None,
        next_poll: Instant::now(),
    };

    for (generation, error) in [
        (2, BuildDiagnostic::generic()),
        (3, BuildDiagnostic::input_scan()),
    ] {
        let failed = root.path().join(format!("generation-{generation}"));
        fs::create_dir(&failed).unwrap();
        fs::write(failed.join(INPUTS), "[]").unwrap();
        std::os::unix::fs::symlink(&live, failed.join("linked-preview")).unwrap();
        watcher.publish_failure(error.clone()).unwrap();

        assert_eq!(watcher.state.attempted, generation);
        assert!(!failed.exists());
        assert!(live.is_dir());
        assert!(!root.path().join(POINTER).exists());
        let mut report = json!({"status": "ready"});
        add_status(root.path(), &mut report).unwrap();
        assert_eq!(report["functionReload"]["generation"], 1);
        assert_eq!(report["functionReload"]["buildError"], json!(error));
    }

    watcher
        .publish_failure(BuildDiagnostic::input_scan())
        .unwrap();
    assert_eq!(watcher.state.attempted, 3);
}

#[test]
fn a_forwarded_sessions_first_function_retries_after_a_post_build_scan_error() {
    use crate::preview::{self, Build};
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicBool;

    let scratch = tempfile::tempdir().unwrap();
    let base = scratch.path().canonicalize().unwrap();
    let project = base.join("project");
    let root = base.join("run");
    let registry = project.join("registry");
    fs::create_dir_all(&registry).unwrap();
    fs::write(registry.join("registry.yaml"), "{}").unwrap();
    fs::write(project.join("manifest.yaml"), "{}").unwrap();
    fs::create_dir(project.join("web")).unwrap();
    crate::private_directory(&root).unwrap();
    let service_file = project.join("service.yaml");
    let settings = json!({"actor": "tester", "page": "/", "breg": {}});
    let dev =
        json!({"issuer": "run", "preview": settings, "people": {"tester": {"roles": ["reader"]}}});
    let mut service = json!({
        "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind": "RStackService",
        "service": {"publicService": "directory", "manifest": "manifest.yaml"},
        "products": {"breg": {"projects": {"directory": {"path": "registry"}}}},
        "ui": {"project": "web", "output": "dist",
               "dev": {"command": ["node", "--version"], "url": "http://127.0.0.1:5173/"}},
        "roles": {"reader": {"actorKind": "human", "accessProfiles": {"breg": ["reader"]}}},
    });
    fs::write(project.join("dev.yaml"), dev.to_string()).unwrap();
    fs::write(&service_file, service.to_string()).unwrap();
    let helper = project.join("build-fixture.sh");
    fs::write(
        &helper,
        "#!/usr/bin/env bash\nset -euo pipefail\n/bin/mkdir \"$3\"\nprintf '%s' '[\"imports/input.ts\"]' > \"$3/function-inputs.json\"\n",
    )
    .unwrap();
    let mut input: RunInput = serde_json::from_value(json!({
        "run_id": "0123456789abcdef0123456789abcdef", "project": project,
        "ttl_seconds": 300, "application_node": "/bin/bash", "session_binary": "/bin/true",
        "plan": {"issuer": "run", "products": [
            {"product": "breg", "project": "registry", "audience": "registry"}
        ], "people": {"tester": {"subject": "tester", "client": "tester-client", "grants": {
            "breg": {"profile": "reader", "scopes": ["records:read"]}
        }}}, "journeyFile": "dev-journeys.yaml", "preview": settings},
        "schema_people": [], "casework_principals": {},
        "binaries": {"breg": {"runtime": "/bin/true", "tool": "/bin/true"}}
    }))
    .unwrap();
    let checked = input
        .plan
        .preview
        .as_ref()
        .unwrap()
        .build_plan(&project, &input.plan, &plan::person_roles(&dev))
        .unwrap();
    let (_, dev_digest) = read_authored_bytes(&project, "dev.yaml").unwrap();
    let (_, service_digest) = read_authored_bytes(&project, "service.yaml").unwrap();
    input.authored_digests = Some(plan::AuthoredDigests {
        dev: dev_digest,
        service: Some(service_digest),
        preview_native: Some(preview::native_source_digest(&registry).unwrap()),
        preview_projects: BTreeMap::new(),
    });
    input.preview = Some(Build {
        helper,
        plan: checked,
    });
    let input = Arc::new(input);
    let stop = AtomicBool::new(false);
    let mut products = ProductRunner::new(Arc::clone(&input), &root, &stop).unwrap();
    products.capture_preview_project().unwrap();
    let mut watcher = Watcher::start(&root, &input).unwrap().unwrap();
    assert!(!watcher.host && watcher.page.is_none());

    service["functions"] = json!({"draft": {"callers": {"page": {"roles": ["reader"]}}}});
    fs::write(&service_file, service.to_string()).unwrap();
    let code = project.join("functions/draft/index.ts");
    fs::create_dir_all(code.parent().unwrap()).unwrap();
    fs::write(code, "export {}\n").unwrap();
    let imports = project.join("imports");
    symlink("imports", &imports).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut poll = |watcher: &mut Watcher| {
        watcher.next_poll = Instant::now();
        watcher.poll(&input, &mut products, None, deadline)
    };

    poll(&mut watcher).unwrap();
    assert_eq!(
        watcher.state.build_error,
        Some(BuildDiagnostic::input_scan())
    );
    assert_eq!(watcher.state.attempted, 2);
    assert!(!root.join("generation-2").exists());
    assert!(!root.join(POINTER).exists());

    fs::rename(&imports, base.join("transient-loop")).unwrap();
    fs::create_dir(&imports).unwrap();
    fs::write(imports.join("input.ts"), "export {}\n").unwrap();
    // The test stops at Session activation after successfully staging the retry.
    let activation = poll(&mut watcher).unwrap_err();
    assert_eq!(
        activation.to_string(),
        "missing preview issuer for Session replacement"
    );
    assert!(root.join("generation-3/function-inputs.json").is_file());
    assert!(!root.join(POINTER).exists());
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
