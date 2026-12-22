use super::*;
use crate::retained_proof;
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
        migration_directories: BTreeSet::new(),
        migration_baseline: BTreeMap::new(),
        migration_snapshot: BTreeMap::new(),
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

struct ForwardedSessionFixture {
    _scratch: tempfile::TempDir,
    base: PathBuf,
    project: PathBuf,
    root: PathBuf,
    service_file: PathBuf,
    service: Value,
    input: Arc<RunInput>,
    stop: std::sync::atomic::AtomicBool,
}

impl ForwardedSessionFixture {
    fn start(&self) -> (ProductRunner<'_>, Watcher) {
        let mut products =
            ProductRunner::new(Arc::clone(&self.input), &self.root, &self.stop).unwrap();
        products.capture_preview_project().unwrap();
        let watcher = Watcher::start(&self.root, &self.input).unwrap().unwrap();
        (products, watcher)
    }

    fn poll(&self, watcher: &mut Watcher, products: &mut ProductRunner<'_>) -> Result<()> {
        watcher.next_poll = Instant::now();
        watcher.poll(
            &self.input,
            products,
            None,
            Instant::now() + Duration::from_secs(30),
        )
    }

    fn status(&self) -> Value {
        let mut report = json!({"status": "ready"});
        add_status(&self.root, &mut report).unwrap();
        report
    }

    fn pointer(&self) -> Value {
        read_json(&self.root.join(POINTER), 1024).unwrap()
    }
}

fn forwarded_session_fixture(configure: impl FnOnce(&Path, &mut Value)) -> ForwardedSessionFixture {
    use crate::preview::{self, Build};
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
    configure(&project, &mut service);
    fs::write(project.join("dev.yaml"), dev.to_string()).unwrap();
    fs::write(&service_file, service.to_string()).unwrap();
    let helper = project.join("build-fixture.sh");
    fs::write(&helper, DEFAULT_BUILD_HELPER).unwrap();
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
    ForwardedSessionFixture {
        _scratch: scratch,
        base,
        project,
        root,
        service_file,
        service,
        input: Arc::new(input),
        stop: AtomicBool::new(false),
    }
}

#[test]
fn a_forwarded_sessions_first_function_retries_after_a_post_build_scan_error() {
    use std::os::unix::fs::symlink;

    let fixture = forwarded_session_fixture(|_, _| {});
    let (mut products, mut watcher) = fixture.start();
    assert!(!watcher.host && watcher.page.is_none());

    let mut service = fixture.service.clone();
    service["functions"] = json!({"draft": {"callers": {"page": {"roles": ["reader"]}}}});
    fs::write(&fixture.service_file, service.to_string()).unwrap();
    let code = fixture.project.join("functions/draft/index.ts");
    fs::create_dir_all(code.parent().unwrap()).unwrap();
    fs::write(code, "export {}\n").unwrap();
    let imports = fixture.project.join("imports");
    symlink("imports", &imports).unwrap();

    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(
        watcher.state.build_error,
        Some(BuildDiagnostic::input_scan())
    );
    assert_eq!(watcher.state.attempted, 2);
    assert!(!fixture.root.join("generation-2").exists());
    assert!(!fixture.root.join(POINTER).exists());

    fs::rename(&imports, fixture.base.join("transient-loop")).unwrap();
    fs::create_dir(&imports).unwrap();
    fs::write(imports.join("input.ts"), "export {}\n").unwrap();
    // The test stops at Session activation after successfully staging the retry.
    let activation = fixture.poll(&mut watcher, &mut products).unwrap_err();
    assert_eq!(
        activation.to_string(),
        "missing preview issuer for Session replacement"
    );
    assert!(fixture
        .root
        .join("generation-3/function-inputs.json")
        .is_file());
    assert!(!fixture.root.join(POINTER).exists());
}

#[test]
fn adding_a_webhook_function_names_webhook_secrets_in_the_restart_refusal() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = forwarded_session_fixture(|_, _| {});
    let (mut products, mut watcher) = fixture.start();

    let dev_file = fixture.project.join("dev.yaml");
    let mut dev: Value = serde_json::from_str(&fs::read_to_string(&dev_file).unwrap()).unwrap();
    dev["preview"]["secrets"] = json!({"hookkey": "secret:file/hookkey"});
    fs::write(&dev_file, dev.to_string()).unwrap();
    let secret = fixture.project.join("fixture/hookkey");
    fs::create_dir_all(secret.parent().unwrap()).unwrap();
    fs::write(&secret, "synthetic-hook\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    let mut service = fixture.service.clone();
    service["functions"] = json!({"receive": {"callers": {"webhook": {
        "scheme": "standard-webhooks", "secret": "hookkey", "delivery": "inline"
    }}}});
    fs::write(&fixture.service_file, service.to_string()).unwrap();
    let code = fixture.project.join("functions/receive/index.ts");
    fs::create_dir_all(code.parent().unwrap()).unwrap();
    fs::write(code, "export {}\n").unwrap();

    fixture.poll(&mut watcher, &mut products).unwrap();
    let message = &watcher.state.build_error.as_ref().unwrap().message;
    assert!(message.contains("webhook secrets"), "{message}");
    assert!(
        message.contains("Stop the run and start it again"),
        "{message}"
    );
    // The running preview keeps its first start.
    assert!(watcher.state.session.is_none());
    assert!(!fixture.root.join("generation-2").exists());
    assert!(!fixture.root.join(POINTER).exists());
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

const ALL_MIGRATION_EDITS: [MigrationEdit; 3] = [
    MigrationEdit::Modify,
    MigrationEdit::Add,
    MigrationEdit::Remove,
];

#[derive(Clone, Copy)]
enum ConnectionUsage {
    Listed,
    Unlisted,
    NoFunctions,
}

#[derive(Clone, Copy)]
enum MigrationEdit {
    Modify,
    Add,
    Remove,
}

fn migration_fixture(usage: ConnectionUsage) -> ForwardedSessionFixture {
    let fixture = forwarded_session_fixture(|project, service| {
        for (relative, contents) in [
            (
                "migrations/ledger/0001_init.sql",
                "CREATE TABLE items (id integer);\n",
            ),
            (
                "migrations/other/0001_other.sql",
                "CREATE TABLE other_items (id integer);\n",
            ),
            (
                "migrations/ledger-other/0001_extra.sql",
                "CREATE TABLE extra_items (id integer);\n",
            ),
            // Provide the import named by the shared build helper's function-inputs.json.
            ("imports/input.ts", "export {}\n"),
        ] {
            let path = project.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        service["connections"] = json!({
            "ledger": {"kind": "postgres", "migrations": "migrations/ledger"}
        });
        if !matches!(usage, ConnectionUsage::NoFunctions) {
            let code = project.join("functions/draft/index.ts");
            fs::create_dir_all(code.parent().unwrap()).unwrap();
            fs::write(code, "export const version = 1;\n").unwrap();
            let mut draft = json!({
                "callers": {"page": {"roles": ["reader"]}},
                "limits": {"timeoutSeconds": 5}
            });
            if matches!(usage, ConnectionUsage::Listed) {
                draft["connections"] = json!(["ledger"]);
            }
            service["functions"] = json!({"draft": draft});
        }
    });
    let checked = &fixture.input.preview.as_ref().unwrap().plan;
    assert!(checked
        .connections
        .get(&LocalId::new("ledger").unwrap())
        .and_then(|connection| connection.migrations.as_ref())
        .is_some());
    assert_eq!(
        checked.function_connection_names().is_empty(),
        !matches!(usage, ConnectionUsage::Listed)
    );
    fixture
}

fn apply_migration_edit(fixture: &ForwardedSessionFixture, edit: MigrationEdit) {
    let dir = fixture.project.join("migrations/ledger");
    match edit {
        MigrationEdit::Modify => {
            // Change byte length so ChangeStamp differs without sleeping.
            fs::write(
                dir.join("0001_init.sql"),
                "CREATE TABLE items (id integer, label text);\n",
            )
            .unwrap();
        }
        MigrationEdit::Add => {
            fs::write(
                dir.join("0002_audit.sql"),
                "CREATE TABLE audit (id integer);\n",
            )
            .unwrap();
        }
        MigrationEdit::Remove => fs::remove_file(dir.join("0001_init.sql")).unwrap(),
    }
}

fn assert_migration_restart(
    fixture: &ForwardedSessionFixture,
    watcher: &Watcher,
    expected_generation: u64,
    expected_pointer: Option<u64>,
) {
    let report = fixture.status();
    assert_eq!(report["functionReload"]["watching"], true);
    assert_eq!(report["functionReload"]["generation"], expected_generation);
    assert_eq!(
        report["functionReload"]["restartNeeded"],
        MIGRATIONS_RESTART_NEEDED
    );
    assert!(report["functionReload"]["pendingGeneration"].is_null());
    assert!(report["functionReload"]["buildError"].is_null());
    assert!(watcher.pending.is_none());
    assert_eq!(watcher.state.attempted, expected_generation);
    assert!(watcher.state.session.is_none());
    assert!(!fixture
        .root
        .join(format!("generation-{}", expected_generation + 1))
        .exists());
    match expected_pointer {
        Some(pointer_generation) => {
            assert_eq!(fixture.pointer(), json!({"generation": pointer_generation}));
        }
        None => assert!(!fixture.root.join(POINTER).exists()),
    }
}

fn assert_reload_clean(fixture: &ForwardedSessionFixture, expected_pending: Option<u64>) {
    let report = fixture.status();
    assert!(report["functionReload"]["restartNeeded"].is_null());
    assert_eq!(report["functionReload"]["generation"], 1);
    assert_eq!(
        report["functionReload"]["pendingGeneration"],
        json!(expected_pending)
    );
    assert!(report["functionReload"]["buildError"].is_null());
}

fn assert_migration_edits_require_restart(usage: ConnectionUsage) {
    for edit in ALL_MIGRATION_EDITS {
        let fixture = migration_fixture(usage);
        let (mut products, mut watcher) = fixture.start();
        apply_migration_edit(&fixture, edit);
        fixture.poll(&mut watcher, &mut products).unwrap();
        assert_migration_restart(&fixture, &watcher, 1, None);
    }
}

#[test]
fn declared_migration_file_changes_require_restart_without_publishing_a_generation() {
    assert_migration_edits_require_restart(ConnectionUsage::Listed);
}

#[test]
fn unlisted_connection_migrations_also_require_restart_when_files_change() {
    for usage in [ConnectionUsage::Unlisted, ConnectionUsage::NoFunctions] {
        assert_migration_edits_require_restart(usage);
    }
}

#[test]
fn migration_change_with_simultaneous_code_or_limit_edit_keeps_active_generation() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();
    let code = fixture.project.join("functions/draft/index.ts");

    fs::write(&code, "export const version = 20;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(fixture.pointer(), json!({"generation": 2}));
    write_private(
        &fixture.root.join(RECEIPT),
        br#"{"generation":2,"attempted":2,"lastReload":123,"startupFailed":false}"#,
    )
    .unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(fixture.status()["functionReload"]["generation"], 2);

    // Simultaneous migration addition and function code edit must keep
    // generation 2 active and publish no candidate.
    apply_migration_edit(&fixture, MigrationEdit::Add);
    fs::write(&code, "export const version = 300;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 2, Some(2));
    assert_eq!(fixture.status()["functionReload"]["lastReload"], 123);

    // A later code edit while the migration folder remains changed must not
    // clear restartNeeded or publish generation 3.
    fs::write(&code, "export const version = 4000;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 2, Some(2));

    let assert_simultaneous_modify_restarts = |usage, edit: fn(&ForwardedSessionFixture)| {
        let fixture = migration_fixture(usage);
        let (mut products, mut watcher) = fixture.start();
        apply_migration_edit(&fixture, MigrationEdit::Modify);
        edit(&fixture);
        fixture.poll(&mut watcher, &mut products).unwrap();
        assert_migration_restart(&fixture, &watcher, 1, None);
    };

    // Simultaneous migration edit and a Session-replaceable limits edit must
    // set restartNeeded instead of starting a Session replacement.
    assert_simultaneous_modify_restarts(ConnectionUsage::Listed, |fixture| {
        let mut updated = fixture.service.clone();
        updated["functions"]["draft"]["limits"]["timeoutSeconds"] = json!(20);
        fs::write(&fixture.service_file, updated.to_string()).unwrap();
    });

    // Simultaneous migration edit and code edit when no function lists the
    // connection must also keep generation 1 active.
    assert_simultaneous_modify_restarts(ConnectionUsage::Unlisted, |fixture| {
        fs::write(
            fixture.project.join("functions/draft/index.ts"),
            "export const version = 20;\n",
        )
        .unwrap();
    });
}

#[test]
fn undeclared_sibling_directory_changes_do_not_trigger_migration_restart() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();
    let sibling_dir = fixture.project.join("migrations/other");
    let prefix_sibling_dir = fixture.project.join("migrations/ledger-other");

    for (path, sql) in [
        (
            sibling_dir.join("0001_other.sql"),
            Some("CREATE TABLE other_items (id integer, note text);\n"),
        ),
        (
            sibling_dir.join("0002_other.sql"),
            Some("CREATE TABLE second_other (id integer);\n"),
        ),
        (sibling_dir.join("0001_other.sql"), None),
        (
            prefix_sibling_dir.join("0002_extra.sql"),
            Some("CREATE TABLE extra_two (id integer);\n"),
        ),
    ] {
        match sql {
            Some(sql) => fs::write(path, sql).unwrap(),
            None => fs::remove_file(path).unwrap(),
        }
        fixture.poll(&mut watcher, &mut products).unwrap();
    }

    assert_reload_clean(&fixture, None);
    assert!(!fixture.root.join(POINTER).exists());
    assert!(!fixture.root.join("generation-2").exists());

    // A normal code edit alongside another undeclared sibling change still
    // builds and publishes generation 2.
    fs::write(
        sibling_dir.join("0003_other.sql"),
        "CREATE TABLE third_other (id integer);\n",
    )
    .unwrap();
    fs::write(
        fixture.project.join("functions/draft/index.ts"),
        "export const version = 20;\n",
    )
    .unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert!(fixture
        .root
        .join("generation-2/function-inputs.json")
        .is_file());
    assert_eq!(fixture.pointer(), json!({"generation": 2}));
    assert_reload_clean(&fixture, Some(2));
}

#[test]
fn later_code_and_limit_edits_after_a_migration_edit_cannot_bypass_restart_needed() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();
    let code = fixture.project.join("functions/draft/index.ts");

    // First, edit only the declared migration file.
    apply_migration_edit(&fixture, MigrationEdit::Modify);
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 1, None);

    // A later code edit while the migration folder remains changed from the
    // startup baseline must keep restartNeeded and publish no generation.
    fs::write(&code, "export const version = 20;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 1, None);

    // A later Session-replaceable limits edit must also keep restartNeeded
    // instead of attempting Session replacement.
    let mut updated = fixture.service.clone();
    updated["functions"]["draft"]["limits"]["timeoutSeconds"] = json!(20);
    fs::write(&fixture.service_file, updated.to_string()).unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 1, None);
}

#[test]
fn empty_declared_migration_directory_and_symlink_changes_require_restart_safely() {
    use std::os::unix::fs::symlink;

    // Adding a file to an initially empty declared migration directory must
    // trigger restartNeeded.
    let empty_fixture = forwarded_session_fixture(|project, service| {
        fs::create_dir_all(project.join("migrations/empty")).unwrap();
        service["connections"] = json!({
            "ledger": {"kind": "postgres", "migrations": "migrations/empty"}
        });
    });
    let (mut products, mut watcher) = empty_fixture.start();
    fs::write(
        empty_fixture.project.join("migrations/empty/0001_init.sql"),
        "CREATE TABLE items (id integer);\n",
    )
    .unwrap();
    empty_fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&empty_fixture, &watcher, 1, None);

    // Adding a symlink loop inside a declared migration directory must not be
    // followed and must trigger restartNeeded without a scan error.
    let symlink_entry = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = symlink_entry.start();
    symlink(
        "0002_loop.sql",
        symlink_entry
            .project
            .join("migrations/ledger/0002_loop.sql"),
    )
    .unwrap();
    symlink_entry.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&symlink_entry, &watcher, 1, None);

    // Replacing an ancestor of the migration directory with a symlink must not
    // traverse through the symlink and must trigger restartNeeded.
    let symlink_ancestor = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = symlink_ancestor.start();
    let relocated = symlink_ancestor.base.join("outside-migrations");
    fs::rename(symlink_ancestor.project.join("migrations"), &relocated).unwrap();
    symlink(&relocated, symlink_ancestor.project.join("migrations")).unwrap();
    symlink_ancestor.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&symlink_ancestor, &watcher, 1, None);
}

#[test]
fn migration_directory_scan_limits_and_read_errors_stay_visible() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePermissions(PathBuf);
    impl Drop for RestorePermissions {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    // Nesting beyond the watcher's depth limit inside a migration directory
    // surfaces a visible input scan error instead of recursing unboundedly.
    let deep = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = deep.start();
    let mut nested = deep.project.join("migrations/ledger");
    for _ in 0..66 {
        nested.push("d");
    }
    fs::create_dir_all(&nested).unwrap();
    deep.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(
        watcher.state.build_error,
        Some(BuildDiagnostic::input_scan())
    );
    assert_eq!(
        deep.status()["functionReload"]["buildError"]["message"],
        INPUT_SCAN_ERROR
    );

    // An unreadable declared migration directory surfaces a visible input scan
    // error, and restoring permissions recovers cleanly.
    let unreadable = migration_fixture(ConnectionUsage::NoFunctions);
    let (mut products, mut watcher) = unreadable.start();
    let dir = unreadable.project.join("migrations/ledger");
    let _guard = RestorePermissions(dir.clone());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    unreadable.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(
        watcher.state.build_error,
        Some(BuildDiagnostic::input_scan())
    );
    assert_eq!(
        unreadable.status()["functionReload"]["buildError"]["message"],
        INPUT_SCAN_ERROR
    );

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    apply_migration_edit(&unreadable, MigrationEdit::Add);
    unreadable.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&unreadable, &watcher, 1, None);
}

const DEFAULT_BUILD_HELPER: &str = "#!/usr/bin/env bash\nset -euo pipefail\n/bin/mkdir \"$3\"\nprintf '%s' '[\"imports/input.ts\"]' > \"$3/function-inputs.json\"\n";

fn write_build_helper(fixture: &ForwardedSessionFixture, extra_command: Option<&str>) {
    let mut script = DEFAULT_BUILD_HELPER.to_owned();
    if let Some(command) = extra_command {
        script.push_str(command);
        script.push('\n');
    }
    fs::write(fixture.project.join("build-fixture.sh"), script).unwrap();
}

#[test]
fn migration_edit_during_build_blocks_candidate_publication() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();
    let code = fixture.project.join("functions/draft/index.ts");

    // Advance cleanly to generation 2 so the prior pointer and receipt exist.
    fs::write(&code, "export const version = 20;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(fixture.pointer(), json!({"generation": 2}));
    write_private(
        &fixture.root.join(RECEIPT),
        br#"{"generation":2,"attempted":2,"lastReload":123,"startupFailed":false}"#,
    )
    .unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(fixture.status()["functionReload"]["generation"], 2);

    // Modify a declared migration inside the build helper while rebuilding code.
    write_build_helper(
        &fixture,
        Some(
            "printf '%s\\n' 'CREATE TABLE items (id integer, edited_during_build text);' > migrations/ledger/0001_init.sql",
        ),
    );
    fs::write(&code, "export const version = 300;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert!(
        fs::read_to_string(fixture.project.join("migrations/ledger/0001_init.sql"))
            .unwrap()
            .contains("edited_during_build")
    );
    assert_migration_restart(&fixture, &watcher, 2, Some(2));
    assert_eq!(fixture.status()["functionReload"]["lastReload"], 123);

    // A later code edit must keep restartNeeded and never publish generation 3.
    write_build_helper(&fixture, None);
    fs::write(&code, "export const version = 4000;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 2, Some(2));
    assert_eq!(fixture.status()["functionReload"]["lastReload"], 123);
}

#[test]
fn migration_edit_during_build_blocks_session_replacement() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();
    let code = fixture.project.join("functions/draft/index.ts");

    // Add a declared migration file inside the build helper while building a
    // Session-replaceable limits edit.
    write_build_helper(
        &fixture,
        Some(
            "printf '%s\\n' 'CREATE TABLE audit (id integer);' > migrations/ledger/0002_during_build.sql",
        ),
    );
    let mut updated = fixture.service.clone();
    updated["functions"]["draft"]["limits"]["timeoutSeconds"] = json!(20);
    fs::write(&fixture.service_file, updated.to_string()).unwrap();

    fixture.poll(&mut watcher, &mut products).unwrap();
    assert!(fixture
        .project
        .join("migrations/ledger/0002_during_build.sql")
        .is_file());
    assert_migration_restart(&fixture, &watcher, 1, None);

    // Later code and limits edits must retain restartNeeded without publishing
    // or attempting Session replacement.
    write_build_helper(&fixture, None);
    fs::write(&code, "export const version = 20;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 1, None);

    updated["functions"]["draft"]["limits"]["timeoutSeconds"] = json!(25);
    fs::write(&fixture.service_file, updated.to_string()).unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_migration_restart(&fixture, &watcher, 1, None);
}

#[test]
fn dev_wiring_restart_keeps_precedence_over_migration_changes() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let (mut products, mut watcher) = fixture.start();

    let dev_file = fixture.project.join("dev.yaml");
    let mut dev: Value = serde_json::from_str(&fs::read_to_string(&dev_file).unwrap()).unwrap();
    dev["preview"]["page"] = json!("/updated");
    fs::write(&dev_file, dev.to_string()).unwrap();
    apply_migration_edit(&fixture, MigrationEdit::Modify);

    fixture.poll(&mut watcher, &mut products).unwrap();
    let report = fixture.status();
    assert_eq!(report["functionReload"]["generation"], 1);
    assert_eq!(
        report["functionReload"]["restartNeeded"],
        DEV_WIRING_RESTART_NEEDED
    );
    assert!(!fixture.root.join(POINTER).exists());
    assert!(!fixture.root.join("generation-2").exists());

    apply_migration_edit(&fixture, MigrationEdit::Add);
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert_eq!(
        fixture.status()["functionReload"]["restartNeeded"],
        DEV_WIRING_RESTART_NEEDED
    );
}

#[test]
fn a_reverted_migration_edit_keeps_rebuilding_paused_until_a_restart_resumes_it() {
    let fixture = migration_fixture(ConnectionUsage::Listed);
    let migration = fixture.project.join("migrations/ledger/0001_init.sql");
    let applied = fs::read(&migration).unwrap();
    let code = fixture.project.join("functions/draft/index.ts");
    {
        let (mut products, mut watcher) = fixture.start();

        // Edit: the run applied migrations at start, so rebuilding pauses and
        // the author reads why and how to resume.
        apply_migration_edit(&fixture, MigrationEdit::Modify);
        fixture.poll(&mut watcher, &mut products).unwrap();
        assert_migration_restart(&fixture, &watcher, 1, None);
        assert_eq!(
            MIGRATIONS_RESTART_NEEDED,
            "restart needed: migration files changed. Migrations apply only when the run starts, so rebuilding stays paused until you stop and start the run, even if you revert the edit."
        );

        // Revert: the bytes match what the run applied, but rebuilding stays
        // paused, and a code edit still publishes nothing.
        fs::write(&migration, &applied).unwrap();
        fixture.poll(&mut watcher, &mut products).unwrap();
        assert_migration_restart(&fixture, &watcher, 1, None);
        fs::write(&code, "export const version = 2;\n").unwrap();
        fixture.poll(&mut watcher, &mut products).unwrap();
        assert_migration_restart(&fixture, &watcher, 1, None);
    }

    // Restart: stopping removes the run directory, and the next start takes
    // the current migration files as its baseline and reports no restart.
    fs::rename(&fixture.root, fixture.base.join("stopped-run")).unwrap();
    crate::private_directory(&fixture.root).unwrap();
    let (mut products, mut watcher) = fixture.start();
    assert_reload_clean(&fixture, None);

    // Rebuild: the next code edit builds and publishes a generation again.
    fs::write(&code, "export const version = 3;\n").unwrap();
    fixture.poll(&mut watcher, &mut products).unwrap();
    assert!(fixture
        .root
        .join("generation-2/function-inputs.json")
        .is_file());
    assert_eq!(fixture.pointer(), json!({"generation": 2}));
    assert_reload_clean(&fixture, Some(2));
}

#[test]
fn function_edits_but_not_page_edits_change_what_kept_journeys_prove() {
    let fixture = forwarded_session_fixture(|_, _| {});
    let page = &fixture.input.preview.as_ref().unwrap().plan.ui.project;
    let artifact = fixture._scratch.path().join("artifact");
    fs::create_dir(&artifact).unwrap();
    let relative = |path: &Path| path.strip_prefix(&fixture.project).unwrap().to_owned();
    let shared = fixture.project.join("shared/input.ts");
    let script = page.join("src/main.ts");
    fs::write(
        artifact.join(INPUTS),
        json!([relative(&shared), relative(&script)]).to_string(),
    )
    .unwrap();
    let digest = || {
        retained_proof::authored_sources(&fixture.input, &fixture.root, Some(&artifact)).unwrap()
    };
    let write = |path: &Path| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "export {}\n").unwrap();
    };

    fs::create_dir_all(fixture.project.join("functions")).unwrap();
    let before = digest();
    write(&script);
    write(&fixture.project.join("functions/node_modules/dependency.js"));
    assert_eq!(digest(), before, "page and installed files");
    write(&shared);
    let imported = digest();
    assert_ne!(imported, before, "a file a function imports");
    write(&fixture.project.join("functions/draft/index.ts"));
    assert_ne!(digest(), imported, "a function");
}
