// SPDX-License-Identifier: Apache-2.0

//! `rstack dev` runs, driven through the launcher in source mode against the
//! development hosts built beside it. Cargo builds only the binaries of the
//! package under test, so build the hosts first:
//! See the two development host build steps in the developer-tools CI shard.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use registry_platform_testing::{RefusingPort, ReservedPort};
use std::{
    fs,
    os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[path = "fixtures/executable.rs"]
mod executable;
use executable::write_executable;

/// A development host CLI built beside `rstack`.
fn host(name: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(env!("CARGO_BIN_EXE_rstack")).with_file_name(name);
    assert!(
        path.is_file(),
        "{} is missing; build the development hosts first: run both development host build steps for the developer-tools shard in .github/workflows/ci.yml",
        path.display()
    );
    path
}

/// `PATH` with a directory holding the test fake Docker CLI as `docker` first,
/// so no run these tests start reaches a real Docker daemon. Without
/// `FAKE_DOCKER_STATE` the fake answers as a Docker CLI whose daemon is not
/// running.
fn fake_docker_path() -> std::ffi::OsString {
    static DIRECTORY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let directory = DIRECTORY.get_or_init(|| {
        let directory =
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dev-run-fake-docker");
        fs::create_dir_all(&directory).unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../registry-rstack-dev/tests/fake-docker.sh")
            .canonicalize()
            .unwrap();
        let link = directory.join("docker");
        match fs::read_link(&link) {
            Ok(target) if target == script => {}
            Ok(_) => {
                fs::remove_file(&link).unwrap();
                symlink(&script, &link).unwrap();
            }
            Err(_) => symlink(&script, &link).unwrap(),
        }
        directory
    });
    let mut paths = vec![directory.clone()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(paths).unwrap()
}

/// `rstack dev` in source mode, with run state under `state` and the JSON
/// report format when `json` is set: no managed installation, the `bregctl`
/// built beside rstack as the BReg host and tool, no Casework tool, the
/// system `false` as every product runtime, since these runs stop before a
/// service starts, and the fake Docker CLI with no daemon.
fn rstack_dev(state: &std::path::Path, json: bool) -> Command {
    rstack_dev_with_host(state, json, &host("bregctl"))
}

fn rstack_dev_with_host(state: &std::path::Path, json: bool, bregctl: &std::path::Path) -> Command {
    let uninstalled = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dev-run-uninstalled");
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command
        .arg("--install-root")
        .arg(uninstalled.join("install"))
        .arg("--bin-dir")
        .arg(uninstalled.join("bin"));
    if json {
        command.args(["--format", "json"]);
    }
    command
        .arg("dev")
        .env("RSTACK_DEV_STATE_DIR", state)
        .env("RSTACK_BREGCTL_BIN", bregctl)
        .env("RSTACK_BREG_BIN", system_binary("false"))
        .env_remove("RSTACK_CASEWORKCTL_BIN")
        .env("RSTACK_CASEWORK_BIN", system_binary("false"))
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .env_remove("RSTACK_DEV_DATABASE_CA")
        .env("PATH", fake_docker_path())
        .env_remove("FAKE_DOCKER_STATE");
    command
}

#[test]
fn canonical_casework_names_its_breg_pair_before_starting_postgresql() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("review");
    let tool = host("caseworkctl");
    let init = Command::new(&tool)
        .args(["init", "--template", "canonical-review"])
        .arg(&project)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let invoke = |action| {
        rstack_dev(&scratch.path().join("runs"), true)
            .arg(action)
            .arg(&project)
            .env("RSTACK_CASEWORKCTL_BIN", &tool)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap()
    };
    let checked = invoke("check");
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let refused = report["diagnostics"][0]["message"].as_str().unwrap();
    let started = invoke("start");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(started.status.code(), Some(1), "{report}");
    let message = report["error"]["message"].as_str().unwrap();
    assert!(message.contains(refused), "{message}");
    assert!(
        message.contains("facility-registry BReg project"),
        "{message}"
    );
    assert!(message.contains("caseworkctl provider pair"), "{message}");
    assert!(!scratch.path().join("runs").exists());
}

/// Runs `rstack --format json dev ARGUMENTS` with run state under `state`.
fn dev_json(state: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    rstack_dev(state, true).args(arguments).output().unwrap()
}

/// A path argument as UTF-8, which every test scratch path is.
fn utf8(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

struct GuardFixture {
    guard: Child,
    workload: Option<rustix::process::Pid>,
}

impl Drop for GuardFixture {
    fn drop(&mut self) {
        if let Some(pid) = self.workload {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.guard.kill();
        let _ = self.guard.wait();
    }
}

#[test]
fn every_host_runs_the_service_guard() {
    for name in [
        "bregctl",
        "caseworkctl",
        "evidencectl",
        "notificationsctl",
        "bookingctl",
        "documentsctl",
        "adapterctl",
        "registry-document-generation",
        "discoveryctl",
    ] {
        hidden_guard_dispatch_reaps_workload_when_controller_closes(&host(name));
    }
}

#[test]
fn launcher_selects_booking_for_a_booking_only_plan() {
    let scratch = tempfile::tempdir().unwrap();
    let probe = scratch.path().join("bookingctl");
    write_executable(
        &probe,
        "#!/bin/sh\n[ \"$1\" = rstack-dev ] && [ \"$2\" = check ]\n",
        0o700,
    );
    fs::write(
        scratch.path().join("dev.yaml"),
        "products: {booking: {path: .}}\naudiences: {booking: urn:example:booking}\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(scratch.path().join("install"))
        .args(["dev", "check"])
        .arg(scratch.path())
        .env("RSTACK_BOOKINGCTL_BIN", &probe)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn breg_init_forwards_local_models_and_writes_working_dev_plans() {
    let scratch = starter_generation("breg", ["bregctl"]);
    let root = scratch.path().canonicalize().unwrap();
    for (name, model, record) in [
        (
            "people.yaml",
            "name: people\nclasses: {Person: {slots: [name]}}\nslots: {name: {range: string}}\n",
            "person",
        ),
        (
            "people.json",
            r#"{"type":"object","properties":{"name":{"type":"string"}}}"#,
            "record",
        ),
    ] {
        fs::write(root.join(name), model).unwrap();
        let project = root.join(format!("project-{name}"));
        let init = starter_launcher(&root)
            .current_dir(&root)
            .args(["breg", "init"])
            .arg(&project)
            .args(["--from", name])
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        let readme = fs::read_to_string(project.join("README.md")).unwrap();
        assert!(
            readme.contains(&format!("### `{record}` from ")),
            "{readme}"
        );
        let checked = rstack_dev(&root, false)
            .arg("check")
            .arg(&project)
            .output()
            .unwrap();
        assert!(checked.status.success(), "{checked:?}");
    }
}

#[test]
fn product_starters_write_plans_that_pass_dev_check() {
    let scratch = tempfile::tempdir().unwrap();
    let evidence_starter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/standalone");
    let publicschema = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/evidence/organization-selection.yaml")
        .canonicalize()
        .unwrap();
    let moved_journey = scratch.path().join("evidence-with-renamed-journey");
    copy_tree(&evidence_starter, &moved_journey);
    fs::rename(
        moved_journey.join("dev-journeys.yaml"),
        moved_journey.join("starter-journeys.yaml"),
    )
    .unwrap();
    let plan = moved_journey.join("dev.yaml");
    fs::write(
        &plan,
        fs::read_to_string(&plan)
            .unwrap()
            .replace("dev-journeys.yaml", "starter-journeys.yaml"),
    )
    .unwrap();
    let mut starters = vec![
        ("breg", "bregctl", "RSTACK_BREGCTL_BIN", vec![]),
        (
            "breg",
            "bregctl",
            "RSTACK_BREGCTL_BIN",
            vec!["--template", "facility-registry"],
        ),
        (
            "breg",
            "bregctl",
            "RSTACK_BREGCTL_BIN",
            vec!["--from", "publicschema", "--selection", utf8(&publicschema)],
        ),
        (
            "evidence",
            "evidencectl",
            "RSTACK_EVIDENCECTL_BIN",
            vec!["--profile", "local", "--template-dir", utf8(&moved_journey)],
        ),
        (
            "notifications",
            "notificationsctl",
            "RSTACK_NOTIFICATIONSCTL_BIN",
            vec![],
        ),
        (
            "documents",
            "documentsctl",
            "RSTACK_DOCUMENTSCTL_BIN",
            vec![],
        ),
        ("adapter", "adapterctl", "RSTACK_ADAPTERCTL_BIN", vec![]),
        (
            "document-generation",
            "registry-document-generation",
            "RSTACK_DOCUMENT_GENERATION_BIN",
            vec![],
        ),
        (
            "discovery",
            "discoveryctl",
            "RSTACK_DISCOVERYCTL_BIN",
            vec![],
        ),
    ];
    for template in [
        "standalone-decision",
        "canonical-review",
        "single-reviewer-approval",
        "two-peer-approval",
        "technical-check-then-authorization",
    ] {
        starters.push((
            "casework",
            "caseworkctl",
            "RSTACK_CASEWORKCTL_BIN",
            vec!["--template", template],
        ));
    }
    for template in [
        "standalone-exact-time",
        "standalone-arrival-window",
        "resource-reservations",
    ] {
        starters.push((
            "booking",
            "bookingctl",
            "RSTACK_BOOKINGCTL_BIN",
            vec!["--template", template],
        ));
    }
    for (index, (product, tool_name, variable, options)) in starters.into_iter().enumerate() {
        let target = scratch.path().join(format!("{product}-{index}"));
        let tool = host(tool_name);
        let initialize = || {
            let mut command = Command::new(&tool);
            if product == "adapter" {
                command.args(["--format", "json"]);
            }
            command
                .arg("init")
                .args(&options)
                .arg(&target)
                .env_remove("REGISTRY_STACK_POSTURE")
                .output()
                .unwrap()
        };
        let output = initialize();
        assert!(
            output.status.success(),
            "{product}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if product == "adapter" {
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["ok"], true);
            assert_eq!(report["command"], "init");
        }
        assert!(target.join("dev.yaml").is_file(), "{product}");
        assert!(target.join("service.yaml").is_file(), "{product}");
        let read = |name: &str| {
            registry_platform_yaml::Reader::new(name)
                .scan(&fs::read(target.join(name)).unwrap())
                .unwrap()
                .unwrap()
                .to_json_value()
        };
        let service = read("service.yaml");
        let dev = read("dev.yaml");
        let service_key = match product {
            "document-generation" => {
                assert!(dev["audiences"][product].is_string(), "{product}");
                "documentGeneration"
            }
            _ => product,
        };
        assert!(service["products"][service_key].is_object(), "{product}");
        assert!(dev.get("products").is_none(), "{product}");
        assert!(dev["audiences"].is_object(), "{product}");
        let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
            .arg("--install-root")
            .arg(scratch.path().join("install"))
            .args(["dev", "check"])
            .arg(&target)
            .env(variable, &tool)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        if options.contains(&"canonical-review") {
            // It reviews the changes of a BReg project that its author still pairs.
            assert_eq!(output.status.code(), Some(1), "{errors}");
            assert!(errors.contains("caseworkctl provider pair"), "{errors}");
            assert!(errors.contains("1 error, 0 warnings"), "{errors}");
            continue;
        }
        assert!(output.status.success(), "{product}: {errors}");
        if product == "evidence" {
            let output = Command::new(&tool)
                .arg("check")
                .arg(&target)
                .arg("--target")
                .arg(target.join("local-target.yaml"))
                .env("REGISTRY_STACK_POSTURE", "development")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "Evidence check: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            for directory in ["schemas", "projections"] {
                let source = scratch.path().join(format!("evidence-{directory}"));
                copy_tree(&evidence_starter, &source);
                symlink(
                    source.join("evidence.yaml"),
                    source.join(directory).join("link.yaml"),
                )
                .unwrap();
                let output = Command::new(&tool)
                    .args([
                        "init",
                        "--format",
                        "json",
                        "--profile",
                        "local",
                        "--template-dir",
                    ])
                    .arg(&source)
                    .arg(scratch.path().join(format!("refused-{directory}")))
                    .env_remove("REGISTRY_STACK_POSTURE")
                    .output()
                    .unwrap();
                assert!(
                    !output.status.success(),
                    "Evidence init copied a symlink from {directory}"
                );
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["diagnostics"][0]["code"], "evidence.init.refused");
            }
        }
        if matches!(product, "adapter" | "discovery") {
            let refused = initialize();
            assert!(!refused.status.success(), "{product} overwrote its starter");
            if product == "adapter" {
                let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
                assert_eq!(report["diagnostics"][0]["code"], "adapterctl.init.refused");
            } else {
                assert_eq!(refused.status.code(), Some(1));
                assert!(String::from_utf8_lossy(&refused.stderr)
                    .contains("choose a new starter directory"));
            }
            let mut check = Command::new(&tool);
            check
                .arg("check")
                .env("REGISTRY_STACK_POSTURE", "development");
            let output = check.arg(&target).output().unwrap();
            assert!(
                output.status.success(),
                "{product}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

/// The supervisor runs each service under `HOST rstack-dev guard`, where HOST
/// is the CLI that runs the supervisor.
fn hidden_guard_dispatch_reaps_workload_when_controller_closes(host: &std::path::Path) {
    let scratch = tempfile::tempdir().unwrap();
    let lock = scratch.path().join("guard.lock");
    let pid_file = scratch.path().join("guard.pid");
    let state_file = scratch.path().join("guard.state");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    let sleep = system_binary("sleep");
    let guard = Command::new(host)
        .args(["rstack-dev", "guard"])
        .arg("--lock")
        .arg(&lock)
        .arg("--pid-file")
        .arg(&pid_file)
        .arg("--state-file")
        .arg(&state_file)
        .arg("--")
        .arg(&sleep)
        .arg("600")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut fixture = GuardFixture {
        guard,
        workload: None,
    };

    let launch_deadline = Instant::now() + Duration::from_secs(60);
    let workload = loop {
        match fs::read_to_string(&pid_file) {
            Ok(raw) => {
                let raw: i32 = raw.trim().parse().unwrap();
                break rustix::process::Pid::from_raw(raw).unwrap();
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("cannot read guard workload PID: {error}"),
        }
        assert!(
            fixture.guard.try_wait().unwrap().is_none(),
            "{} guard exited before publishing its workload PID",
            host.display()
        );
        assert!(
            Instant::now() < launch_deadline,
            "{} guard did not publish its workload PID",
            host.display()
        );
        thread::sleep(Duration::from_millis(10));
    };
    fixture.workload = Some(workload);
    assert_eq!(fs::read(&state_file).unwrap(), b"launching\n");

    drop(fixture.guard.stdin.take());
    let stop_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if fixture.guard.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < stop_deadline,
            "{} guard did not stop after its controller closed",
            host.display()
        );
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(fs::read(&state_file).unwrap(), b"complete\n");
    assert_eq!(
        rustix::process::test_kill_process_group(workload),
        Err(rustix::io::Errno::SRCH)
    );
    fixture.workload = None;
}

fn service(root: &std::path::Path, roles: &str) {
    fs::write(
        root.join("service.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n{roles}"
        ),
    )
    .unwrap();
}

fn project(root: &std::path::Path, extra: &str) {
    fs::write(
        root.join("registry.yaml"),
        include_str!(
            "../../../products/platform/conformance/projects/breg-project-dev/registry/registry.yaml"
        ),
    )
    .unwrap();
    service(
        root,
        "  operator: {actorKind: service, accessProfiles: {breg: [operator]}}\n",
    );
    fs::write(
        root.join("dev.yaml"),
        format!(
            "# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/dev/dev.v1alpha1.schema.json\n\
apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\n\
kind: RStackDev\n\
issuer: https://issuer.example.invalid\n\
products:\n  breg: {{projects: {{breg: {{path: .}}}}}}\naudiences:\n  breg: registry\n\
people:\n  operator:\n    subject: operator\n    client: operator-client\n    roles: [operator]\n\
journeyFile: dev-journeys.yaml\n\
{extra}"
        ),
    )
    .unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("dev-journeys.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: smoke\n    steps:\n      - {id: read, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/journeys.yaml"),
        include_str!(
            "../../../products/platform/conformance/projects/breg-project-dev/registry/tests/journeys.yaml"
        ),
    )
    .unwrap();
}

fn authored_journeys(root: &std::path::Path, journeys: &str) {
    project(root, "");
    fs::write(
        root.join("dev-journeys.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n{journeys}"
        ),
    )
    .unwrap();
}

const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

/// Validates a helper failure against the documented error schema and checks
/// its class.
fn assert_error_envelope(report: &serde_json::Value, class: &str) {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../../products/platform/schemas/rstack-dev-error.v1.schema.json"
    ))
    .unwrap();
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    if let Err(errors) = schema.validate(report) {
        let errors: Vec<_> = errors.map(|error| error.to_string()).collect();
        panic!("{report} violates the error schema: {errors:?}");
    }
    assert_eq!(report["error"]["class"], class, "{report}");
}

#[test]
fn start_and_check_refuse_explicit_production_and_invalid_postures() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("evidence");
    copy_tree(&example_project("evidence/examples/standalone"), &project);
    for (posture, code) in [
        ("production", "platform.posture.conflict"),
        ("staging", "platform.posture.invalid-value"),
    ] {
        for action in ["start", "check"] {
            let output = rstack_dev_with_host(&state, true, &system_binary("false"))
                .args([action, utf8(&project)])
                .env_remove("RSTACK_EVIDENCECTL_BIN")
                .env_remove("RSTACK_EVIDENCE_BIN")
                .env("REGISTRY_STACK_POSTURE", posture)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(2),
                "{action} with {posture}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            if action == "start" {
                assert_error_envelope(&report, "usage");
                assert!(report["error"]["message"].as_str().unwrap().contains(code));
            } else {
                assert_eq!(report["status"], "usage-error");
                assert_eq!(report["ok"], false);
                assert_eq!(report["command"], "dev-check");
                assert_eq!(report["kind"], "BRegCtlReport");
                assert_eq!(
                    report["apiVersion"],
                    "id.registrystack.org/formats/breg/ctl-report/v1alpha1"
                );
                assert!(report["version"]
                    .as_str()
                    .is_some_and(|version| !version.is_empty()));
                assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
            }
        }
    }
    assert!(!state.exists());
}

#[test]
fn launcher_execs_every_dev_host_in_development_posture() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    let probe = scratch.path().join("posture-probe");
    write_executable(
        &probe,
        "#!/bin/sh\n[ \"${REGISTRY_STACK_POSTURE-}\" = development ]\n",
        0o700,
    );
    for (arguments, posture) in [
        (vec!["check", utf8(&project)], None),
        (vec!["start", utf8(&project)], None),
        (vec!["status", RUN_ID], Some("production")),
        (
            vec!["token", RUN_ID, "--as", "operator"],
            Some("production"),
        ),
        (vec!["stop", RUN_ID], Some("production")),
    ] {
        let mut command = rstack_dev_with_host(&state, true, &probe);
        command.args(&arguments);
        if let Some(posture) = posture {
            command.env("REGISTRY_STACK_POSTURE", posture);
        } else {
            command.env_remove("REGISTRY_STACK_POSTURE");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{} host did not observe development posture: {}",
            arguments[0],
            output.status
        );
    }
}

/// A run directory whose supervisor is gone: its lock file exists, unlocked.
fn lost_run(state: &std::path::Path) -> std::path::PathBuf {
    let root = state.join(RUN_ID);
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("worker.lock"), "").unwrap();
    root
}

#[test]
fn every_helper_failure_prints_the_error_envelope() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    lost_run(&state);
    let missing_project = scratch.path().join("missing");
    let other_run = "fedcba9876543210fedcba9876543210";
    let cases = [
        (
            "start of a missing project",
            vec!["start", utf8(&missing_project)],
            "domain",
            1,
        ),
        (
            "start with a bad ttl",
            vec!["start", utf8(scratch.path()), "--ttl", "9"],
            "usage",
            2,
        ),
        (
            "status with a malformed run ID",
            vec!["status", "../x"],
            "usage",
            2,
        ),
        (
            "token with a malformed person",
            vec!["token", other_run, "--as", "../x"],
            "usage",
            2,
        ),
        (
            "token for a run that does not exist",
            vec!["token", other_run, "--as", "operator"],
            "usage",
            2,
        ),
        (
            "stop with a malformed run ID",
            vec!["stop", "../x"],
            "usage",
            2,
        ),
        (
            "recover with a malformed run ID",
            vec!["stop", "../x", "--recover"],
            "usage",
            2,
        ),
        (
            "status of a run whose supervisor is lost",
            vec!["status", RUN_ID],
            "operational",
            3,
        ),
        (
            "stop of a run whose supervisor is lost",
            vec!["stop", RUN_ID],
            "operational",
            3,
        ),
    ];
    for (name, arguments, class, exit) in cases {
        let output = dev_json(&state, &arguments);
        assert_eq!(output.status.code(), Some(exit), "{name}: {output:?}");
        assert!(output.stderr.is_empty(), "{name}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{name}: {error}: {output:?}"));
        assert_error_envelope(&report, class);
        if class == "operational" {
            assert_eq!(report["run_id"], RUN_ID, "{name}");
            assert_eq!(report["recovery"]["kind"], "lost-supervisor", "{name}");
        } else {
            assert!(report.get("run_id").is_none(), "{name}: {report}");
        }
    }
}

#[test]
fn declared_application_requires_a_built_root_before_allocating_a_run() {
    let scratch = tempfile::tempdir().unwrap();
    project(scratch.path(), "");
    let plan_file = scratch.path().join("dev.yaml");
    let plan = fs::read_to_string(&plan_file)
        .unwrap()
        .replace("issuer: https://issuer.example.invalid", "issuer: run");
    fs::write(
        &plan_file,
        format!(
            "{plan}\napplication:\n  client: browser-client\n  callbackPath: /callback\n  healthPath: /health\n  entry: dist/main.js\n  prepare: dist/prepare.js\n  checker: dist/check.js\n  deployment: deployment.json\n  configSchema: example/host-run/v1\n  configEnvironment: HOST_CONFIG\n  prepareVersion: example-prepare 1.0\n"
        ),
    )
    .unwrap();
    fs::write(scratch.path().join("deployment.json"), "{}").unwrap();
    let state = scratch.path().join("state");
    let checked = dev_json(&state, &["check", utf8(scratch.path())]);
    assert!(checked.status.success(), "{checked:?}");
    assert!(!state.exists());
    let result = dev_json(&state, &["start", utf8(scratch.path())]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    assert!(report["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--application-root"));
    assert!(!state.exists());
}

#[test]
fn a_helper_failure_without_json_prints_one_line_and_the_same_exit_class() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    lost_run(&state);
    let output = rstack_dev(&state, false)
        .args(["status", RUN_ID])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.starts_with("rstack dev: run "), "{text}");
    assert!(text.contains("lost its supervisor"), "{text}");
}

fn recover(state: &std::path::Path, run_id: &str) -> std::process::Output {
    dev_json(state, &["stop", run_id, "--recover"])
}

#[test]
fn recover_of_an_absent_run_reports_it_stopped() {
    let scratch = tempfile::tempdir().unwrap();
    let output = recover(&scratch.path().join("state"), RUN_ID);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "stopped");
}

#[test]
fn stop_takes_a_project_path_and_names_the_run_id_for_clean_and_recover() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("age-check");
    fs::create_dir(&project).unwrap();
    let project = utf8(&project);

    // Like status, stop treats anything that is not a run ID as a project path.
    let output = dev_json(&state, &["stop", project]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let message = report["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("There is no live run for this project."),
        "{message}"
    );

    for option in ["--clean", "--recover"] {
        for target in [".", project] {
            let output = dev_json(&state, &["stop", target, option]);
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_error_envelope(&report, "usage");
            let message = report["error"]["message"].as_str().unwrap();
            assert_eq!(
                message,
                format!(
                    "{option} needs the run ID printed by rstack dev start. Find it with rstack dev status {target}"
                ),
            );
        }
    }
}

#[test]
fn recover_refuses_a_run_with_a_running_supervisor() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let root = lost_run(&state);
    let lock = fs::File::open(root.join("worker.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();

    let output = recover(&state, RUN_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let message = report["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("still has a running supervisor"),
        "{message}"
    );
    assert!(root.exists());
}

#[test]
fn recover_refuses_a_run_without_a_supervisor_lock() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let root = lost_run(&state);
    fs::remove_file(root.join("worker.lock")).unwrap();

    let output = recover(&state, RUN_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    assert!(root.exists());
}

#[test]
fn recover_that_cannot_proceed_reports_the_facts_and_changes_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let root = lost_run(&state);

    let output = recover(&state, RUN_ID);

    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    assert_eq!(report["run_id"], RUN_ID);
    assert_eq!(report["recovery"]["kind"], "lost-supervisor");
    assert!(report["recovery"]["run_directory"]
        .as_str()
        .unwrap()
        .ends_with(RUN_ID));
    let message = report["error"]["message"].as_str().unwrap();
    assert!(message.contains("could not be recovered"), "{message}");
    assert!(root.exists());
}

/// A lost run that started its own PostgreSQL container: its captured plan
/// records the managed database, and it recorded the server's identity, which
/// a run on a server the operator named could only release with that
/// server's administrator URL.
fn lost_managed_run(state: &std::path::Path) -> std::path::PathBuf {
    let root = lost_run(state);
    fs::create_dir(root.join("guards")).unwrap();
    fs::set_permissions(root.join("guards"), fs::Permissions::from_mode(0o700)).unwrap();
    let input = serde_json::json!({
        "run_id": RUN_ID, "project": "/project", "ttl_seconds": 60,
        "plan": {
            "issuer": "https://issuer.example.invalid",
            "products": [{"product": "breg", "project": ".", "audience": "registry"}],
            "people": {"operator": {
                "subject": "operator", "client": "operator-client",
                "grants": {"breg": {"profile": "operator", "scopes": []}}
            }},
            "journeyFile": "dev-journeys.yaml"
        },
        "schema_people": [],
        "breg_authority": {
            "principal": "p", "purpose": false, "requires_postgis": false,
            "encrypts_fields": false, "named_clients": []
        },
        "casework_principals": {},
        "binaries": {},
        "managed_database": true
    });
    fs::write(root.join("input.json"), input.to_string()).unwrap();
    fs::write(
        root.join("postgres-identity.json"),
        r#"{"system_identifier":7000000000000000001,"database":"postgres"}"#,
    )
    .unwrap();
    root
}

#[test]
fn clean_removes_the_retained_state_of_an_ended_managed_run() {
    use std::os::unix::fs::DirBuilderExt;

    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let key = "feedfeedfeedfeedfeedfeedfeedfeed";
    let project = state.join(format!("development-project-{key}"));
    fs::DirBuilder::new().mode(0o700).create(&project).unwrap();
    for (name, value) in [
        ("generation".to_owned(), "generation"),
        ("docker-daemon".to_owned(), "fixture-daemon"),
        (format!("run-{RUN_ID}"), key),
    ] {
        let path = project.join(name);
        fs::write(&path, value).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let database = RefusingPort::new();
    let docker = fake_docker_state(scratch.path(), database.port());
    let volumes = docker.join("volumes");
    fs::create_dir(&volumes).unwrap();
    let volume = volumes.join(format!("rstack-development-project-{key}"));
    fs::write(&volume, format!("org.registrystack.rstack.development-project={key}\norg.registrystack.rstack.generation=generation\n")).unwrap();
    let clean = || {
        rstack_dev(&state, true)
            .env("FAKE_DOCKER_STATE", &docker)
            .args(["stop", RUN_ID, "--clean"])
            .output()
            .unwrap()
    };

    let lock = fs::File::create(state.join(format!("development-project-{key}.lock"))).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let held = clean();
    assert_eq!(held.status.code(), Some(1), "{held:?}");
    assert!(project.exists() && volume.exists());
    drop(lock);

    let output = clean();
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "stopped");
    assert_eq!(report["cleaned"], true);
    assert!(!project.exists() && !volume.exists());

    let retry = clean();
    assert!(retry.status.success(), "{retry:?}");
    let report: serde_json::Value = serde_json::from_slice(&retry.stdout).unwrap();
    assert_eq!(report["status"], "stopped");
    assert_eq!(report["message"], "Nothing left to clean for this run ID.");
    assert!(report.get("cleaned").is_none());
}

#[test]
fn recover_needs_no_database_url_for_managed_runs() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let root = lost_managed_run(&state);
    let database = RefusingPort::new();
    let docker = fake_docker_state(scratch.path(), database.port());
    let containers = docker.join("containers");
    fs::create_dir(&containers).unwrap();
    let ours = "a".repeat(64);
    let theirs = "b".repeat(64);
    fs::write(
        containers.join(&ours),
        format!("{DEV_RUN_LABEL}={RUN_ID}\n"),
    )
    .unwrap();
    fs::write(
        containers.join(&theirs),
        format!("{DEV_RUN_LABEL}=fedcba9876543210fedcba9876543210\n"),
    )
    .unwrap();
    let with_docker = |arguments: &[&str]| {
        rstack_dev(&state, true)
            .env("FAKE_DOCKER_STATE", &docker)
            .args(arguments)
            .output()
            .unwrap()
    };

    // The lost run's recovery facts name its container, in the documented
    // error shape.
    let status = with_docker(&["status", RUN_ID]);
    assert_eq!(status.status.code(), Some(3), "{status:?}");
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    let container = format!("rstack-dev-{RUN_ID}");
    assert_eq!(report["recovery"]["container"], container, "{report}");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&container),
        "{report}"
    );

    let output = with_docker(&["stop", RUN_ID, "--recover"]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "stopped", "{report}");
    assert_eq!(
        report["recovered"]["containers"],
        serde_json::json!([ours]),
        "{report}"
    );
    assert!(!root.exists());
    let left: Vec<_> = fs::read_dir(&containers)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, [theirs]);
}

fn semantic_project(root: &std::path::Path, product: &str, step_extra: &str) {
    project(root, "");
    let profile = if product == "breg" {
        "operator"
    } else {
        "private-profile-marker"
    };
    service(
        root,
        &format!(
            "  operator: {{actorKind: service, accessProfiles: {{{product}: [{profile}]}}}}\n"
        ),
    );
    fs::write(
        root.join("dev.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\n\
kind: RStackDev\n\
issuer: https://issuer.example.invalid\n\
products:\n  breg: {projects: {breg: {path: .}}}\naudiences:\n  breg: private-audience-marker\n\
people:\n  operator:\n    subject: private-subject-marker\n    client: private-client-marker\n    roles: [operator]\n\
journeyFile: dev-journeys.yaml\n",
    )
    .unwrap();
    let journeys = fs::read_to_string(root.join("tests/journeys.yaml")).unwrap();
    fs::write(
        root.join("tests/journeys.yaml"),
        journeys.replace("principal: operator", "principal: private-subject-marker"),
    )
    .unwrap();
    fs::write(
        root.join("dev-journeys.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: smoke\n    steps:\n      - id: read\n        product: breg\n        as: operator\n        method: GET\n        path: /v1/records/records\n        expect: {{status: 200}}\n{step_extra}"
        ),
    )
    .unwrap();
}

fn fixture_project(root: &std::path::Path, extra: &str) {
    project(root, extra);
    fs::write(
        root.join("tests/journeys.yaml"),
        concat!(
            "apiVersion: id.registrystack.org/formats/breg/journeys/v1\n",
            "kind: BRegJourneys\n",
            "journeys:\n",
            "  - id: real-journey\n",
            "    steps:\n",
            "      - id: real-step\n",
            "        recordType: record\n",
            "        accessProfile: operator\n",
            "        claims: {principal: operator}\n",
            "        request: {type: list}\n",
            "        expect: {outcome: success, status: 200, count: 0}\n",
        ),
    )
    .unwrap();
}

#[test]
fn authored_stack_journeys_coexist_with_native_breg_fixture_journeys() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), "");
    let dev = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
    let (prefix, _) = dev.split_once("journeyFile:").unwrap();
    fs::write(
        scratch.path().join("dev.yaml"),
        format!("{prefix}journeyFile: dev-journeys.yaml\nschemaTestPeople:\n  real-journey:\n    real-step: operator\n"),
    )
    .unwrap();
    fs::write(
        scratch.path().join("dev-journeys.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert!(result.status.success(), "{result:?}");
    assert!(!state.exists());
    fs::rename(
        scratch.path().join("tests/journeys.yaml"),
        scratch.path().join("tests/journeys.saved"),
    )
    .unwrap();
    let result = check(scratch.path(), &state, true);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(!state.exists());
}

#[test]
fn check_never_repeats_free_text_written_as_an_access_profile() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), "");
    let dev = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
    let (prefix, _) = dev.split_once("journeyFile:").unwrap();
    fs::write(
        scratch.path().join("dev.yaml"),
        format!("{prefix}journeyFile: dev-journeys.yaml\n"),
    )
    .unwrap();
    for status in [200, 403] {
        fs::write(
            scratch.path().join("dev-journeys.yaml"),
            format!("apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: read\n    steps:\n      - {{id: list, product: breg, as: operator, method: GET, path: \"/v1/records/records?accessProfile=Bearer%20SECRET-1\", expect: {{status: {status}}}}}\n"),
        )
        .unwrap();
        for json in [true, false] {
            let result = check(scratch.path(), &state, json);

            assert_eq!(result.status.code(), Some(1), "{result:?}");
            let output = [result.stdout, result.stderr].concat();
            let output = String::from_utf8(output).unwrap();
            assert!(!output.contains("SECRET"), "{output}");
            assert!(output.contains("/journeys/0/steps/0/path"), "{output}");
            assert!(output.contains("Step `list`"), "{output}");
        }
    }
    assert!(!state.exists());
}

fn check(root: &std::path::Path, state: &std::path::Path, json: bool) -> std::process::Output {
    rstack_dev(state, json)
        .args(["check", utf8(root), "--deny-warnings"])
        .output()
        .unwrap()
}

fn start(root: &std::path::Path, state: &std::path::Path) -> std::process::Output {
    dev_json(state, &["start", utf8(root)])
}

fn check_with_casework_tool(
    root: &std::path::Path,
    state: &std::path::Path,
    tool: &std::path::Path,
) -> std::process::Output {
    rstack_dev(state, true)
        .args(["check", utf8(root), "--deny-warnings"])
        .env("RSTACK_CASEWORKCTL_BIN", tool)
        .output()
        .unwrap()
}

fn start_with_casework_tool(
    root: &std::path::Path,
    state: &std::path::Path,
    tool: &std::path::Path,
) -> std::process::Output {
    rstack_dev(state, true)
        .args(["start", utf8(root)])
        .env("RSTACK_CASEWORKCTL_BIN", tool)
        .output()
        .unwrap()
}

// The synthetic Casework helper projects the known reviewer profile and
// echoes the issuer and audience in the runner's facts-only input. Its receipt
// is the complete owner report an offline check requires, counting the facts
// it wrote.
const CASEWORK_FACTS_COMMAND: &str = concat!(
    r#"if [[ $3 == generate ]]; then"#,
    "\n",
    r#"  [[ $# -eq 9 && $4 == identity-facts && -f $5/casework.yaml && $6 == --runtime-config && $8 == --output ]]"#,
    "\n",
    r#"  input=$(<"$7")"#,
    "\n",
    r#"  issuer_pattern='[[:blank:]]issuer: ([^[:space:]]+)'"#,
    "\n",
    r#"  audience_pattern='[[:blank:]]audience: ([^[:space:]]+)'"#,
    "\n",
    r#"  [[ $input =~ $issuer_pattern ]]"#,
    "\n",
    r#"  issuer=${BASH_REMATCH[1]}"#,
    "\n",
    r#"  [[ $input =~ $audience_pattern ]]"#,
    "\n",
    r#"  audience=${BASH_REMATCH[1]}"#,
    "\n",
    r#"  printf '{"apiVersion":"id.registrystack.org/formats/platform/identity-facts/v1","kind":"PlatformIdentityFacts","product":"casework","issuer":"%s","audience":"%s","allowedClients":"unrestricted","claims":{"registry_actor_kind":"string"},"accessProfiles":[{"id":"reviewer","scopes":["casework:review"],"actorKind":"human"}]}\n' "$issuer" "$audience" >"$9""#,
    "\n",
    r#"  printf '{"ok":true,"command":"generate-identity-facts","status":"complete","apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","accessProfiles":1,"assertionIssuers":0,"claims":1,"output":"%s","product":"casework","posture":{"value":"development","source":"environment"},"diagnostics":[]}\n' "$9""#,
    "\n",
    "  exit 0\n",
    "fi\n",
);

fn fake_casework_tool(root: &std::path::Path) -> std::path::PathBuf {
    fake_casework_tool_with_status_profile(root, "operator")
}

/// A `caseworkctl` whose `proposal-context` provider names `status_profile`
/// for the `service-status` capability. Its `check` refuses a runtime file
/// whose context provider resource is `registry`, as Casework does.
fn fake_casework_tool_with_status_profile(
    root: &std::path::Path,
    status_profile: &str,
) -> std::path::PathBuf {
    let tool = root.join("caseworkctl");
    write_executable(
        &tool,
        format!("#!/usr/bin/env bash\nset -euo pipefail\n{CASEWORK_FACTS_COMMAND}") + concat!(
            "[[ $1 == --format && $2 == json && -f $4/casework.yaml ]]\n",
            "if [[ $3 == check ]]; then\n",
            "  [[ $# -eq 6 && $5 == --runtime-config && -f $6 ]]\n",
            "  if grep -qE '^[[:blank:]]+resource: registry$' \"$6\"; then\n",
            "    printf '%s\\n' '",
            "{\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
            "\"kind\":\"CaseworkReport\",\"command\":\"check\",\"status\":\"domain-refusal\",\"ok\":false,",
            "\"diagnostics\":[{\"severity\":\"error\",\"code\":\"casework.runtime.invalid-context-provider\",",
            "\"artifact\":\"CaseworkRuntimeConfig\",\"path\":\"/contextProviders/proposal-context/resource\",",
            "\"message\":\"contextProviders.proposal-context.resource: the resource must be one absolute URI without a fragment or userinfo\",",
            "\"suggestedAction\":\"Correct the context provider member so it meets the rule the message names.\"}]}'\n",
            "    exit 1\n",
            "  fi\n",
            "  printf '%s\\n' '",
            "{\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
            "\"kind\":\"CaseworkReport\",\"command\":\"check\",\"status\":\"complete\",\"ok\":true,",
            "\"diagnostics\":[]}'\n",
            "  exit 0\n",
            "fi\n",
            "[[ $# -eq 4 && $3 == explain ]]\n",
            "printf '%s\\n' '",
            "{\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
            "\"kind\":\"CaseworkReport\",\"command\":\"explain\",\"status\":\"complete\",\"ok\":true,",
            "\"accessProfiles\":[{\"id\":\"reviewer\",\"principalClaim\":\"sub\"}],",
            "\"reviewPolicies\":[{\"dependencies\":{\"accessProfiles\":[{\"id\":\"reviewer\",\"principalClaim\":\"sub\"}]}}],",
            "\"trustedProducers\":[{\"id\":\"review-producer\"}],",
            "\"contextProviders\":[{\"id\":\"proposal-context\",",
            "\"serviceProfiles\":{\"service-status\":\"",
        )
            + status_profile
            + "\"}}]}'\n",
        0o700,
    );
    tool
}

fn casework_reference_project(
    root: &std::path::Path,
    casework_profile: &str,
    bindings: &str,
) -> std::path::PathBuf {
    fs::write(
        root.join("registry.yaml"),
        include_str!(
            "../../../products/platform/conformance/projects/breg-project-dev/registry/registry.yaml"
        )
        // The context-provider binding requests the operator's product scope.
        .replace("requiredScopes: unrestricted", "requiredScopes: [registry:read]"),
    )
    .unwrap();
    service(
        root,
        &format!(
            "  operator: {{actorKind: service, accessProfiles: {{breg: [operator]}}}}\n  reviewer: {{actorKind: human, accessProfiles: {{casework: [{casework_profile}]}}}}\n"
        ),
    );
    fs::create_dir(root.join("casework")).unwrap();
    fs::write(root.join("casework/casework.yaml"), "fixture\n").unwrap();
    fs::create_dir(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/journeys.yaml"),
        concat!(
            "apiVersion: id.registrystack.org/formats/breg/journeys/v1\n",
            "kind: BRegJourneys\n",
            "journeys:\n",
            "  - id: real-journey\n",
            "    steps:\n",
            "      - id: real-step\n",
            "        recordType: record\n",
            "        accessProfile: operator\n",
            "        claims: {principal: operator}\n",
            "        request: {type: list}\n",
            "        expect: {outcome: success, status: 200, count: 0}\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("dev.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\n\
kind: RStackDev\n\
issuer: https://issuer.example.invalid\n\
products:\n  breg: {{projects: {{breg: {{path: .}}}}}}\n  casework: {{path: casework}}\naudiences:\n  breg: \"urn:example:registry\"\n  casework: \"urn:example:review\"\n\
people:\n  operator:\n    subject: operator\n    client: operator-client\n    roles: [operator]\n  reviewer:\n    subject: reviewer\n    client: reviewer-client\n    roles: [reviewer]\n\
journeyFile: dev-journeys.yaml\n\
{bindings}"
        ),
    )
    .unwrap();
    fs::write(
        root.join("dev-journeys.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: smoke\n    steps:\n      - {id: read, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    )
    .unwrap();
    fake_casework_tool(root)
}

fn assert_dangling_schema_assignment(
    extra: &str,
    path: &str,
    message: &str,
    suggested_action: &str,
) {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), extra);

    let checked = check(scratch.path(), &state, true);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["kind"], "BRegCtlReport");
    assert_eq!(report["command"], "dev-check");
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-plan");
    assert_eq!(diagnostic["path"], path);
    assert_eq!(diagnostic["message"], message);
    assert_eq!(diagnostic["suggestedAction"], suggested_action);
    assert!(!state.exists());

    let started = start(scratch.path(), &state);

    assert_eq!(started.status.code(), Some(1), "{started:?}");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains(path), "{error}");
    assert!(error.contains(message), "{error}");
    assert!(error.contains(suggested_action), "{error}");
    assert!(!state.exists());
}

#[test]
fn check_validates_the_closed_plan_without_allocating_run_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");

    let result = check(scratch.path(), &state, true);

    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["kind"], "BRegCtlReport");
    assert_eq!(report["command"], "dev-check");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["ok"], true);
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert!(!state.exists());
}

const DIRECT_SERVICE: &str = "\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  operator: {actorKind: service, accessProfiles: {breg: [operator]}}
products:
  breg:
    projects:
      demo: {path: .}
";

fn composed_project(root: &std::path::Path) -> String {
    project(root, "");
    fs::write(root.join("service.yaml"), DIRECT_SERVICE).unwrap();
    let dev_file = root.join("dev.yaml");
    let dev = fs::read_to_string(&dev_file).unwrap().replace(
        "products:\n  breg: {projects: {breg: {path: .}}}\naudiences:\n  breg: registry\n",
        "audiences: {demo: registry}\n",
    );
    fs::write(dev_file, &dev).unwrap();
    dev
}

#[test]
fn check_assembles_products_from_service_without_writing_a_dev_plan() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let dev = composed_project(scratch.path());

    let output = check(scratch.path(), &state, true);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "dev-check");
    assert_eq!(report["previewMode"], "none");
    assert_eq!(report["developmentProducts"][0]["kind"], "breg");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert_eq!(
        fs::read_to_string(scratch.path().join("dev.yaml")).unwrap(),
        dev
    );
    assert_eq!(
        fs::read_to_string(scratch.path().join("service.yaml")).unwrap(),
        DIRECT_SERVICE
    );
    assert!(!state.exists());
}

/// A flow tool that accepts every project unless the project has a file named
/// `refuse-COMMAND`, and appends each command to `calls` beside itself.
fn fake_flow_tool(root: &std::path::Path) -> std::path::PathBuf {
    let tool = root.join("fake-flow");
    write_executable(
        &tool,
        r#"#!/usr/bin/env bash
set -euo pipefail
command=$3
project=${!#}
if [[ $command == check ]]; then
  [[ $4 == --service && $5 == */service.yaml && -f $5 ]]
fi
printf '%s\n' "$command" >>"${0%/*}/calls"
identity='"apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","version":"1.0.0"'
if [[ -f $project/refuse-$command ]]; then
  printf '{%s,"command":"%s","ok":false,"status":"domain-refusal","diagnostics":[{"severity":"error","code":"flow.private","path":"/private","message":"private-flow-finding","suggestedAction":"Correct it."}]}\n' "$identity" "$command"
  exit 1
fi
printf '{%s,"command":"%s","ok":true,"status":"complete","diagnostics":[]}\n' "$identity" "$command"
"#,
        0o700,
    );
    tool
}

#[test]
fn check_runs_the_examples_of_a_flow_that_a_run_does_not_start() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("service");
    let state = scratch.path().join("state");
    fs::create_dir(&root).unwrap();
    composed_project(&root);
    // A person's role can also reach the flow, which issues no access here.
    fs::write(
        root.join("service.yaml"),
        format!("{DIRECT_SERVICE}  flow: {{projects: {{steps: {{path: steps}}}}}}\n")
            .replace("breg: [operator]", "breg: [operator], flow: [starter]"),
    )
    .unwrap();
    assert!(fs::read_to_string(root.join("service.yaml"))
        .unwrap()
        .contains("flow: [starter]"));
    fs::create_dir(root.join("steps")).unwrap();
    fs::write(root.join("steps/flow.yaml"), "").unwrap();
    let tool = fake_flow_tool(scratch.path());
    let check = |json: bool, tool: &std::path::Path| {
        rstack_dev(&state, json)
            .args(["check", utf8(&root), "--deny-warnings"])
            .env("RSTACK_FLOW_BIN", tool)
            .output()
            .unwrap()
    };

    let passed = check(true, &tool);
    assert!(passed.status.success(), "{passed:?}");
    let report: serde_json::Value = serde_json::from_slice(&passed.stdout).unwrap();
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert_eq!(report["unstartedFlows"], serde_json::json!(["steps"]));
    assert_eq!(
        fs::read_to_string(scratch.path().join("calls")).unwrap(),
        "check\ntest\n"
    );
    let human = check(false, &tool);
    assert!(
        String::from_utf8_lossy(&human.stdout)
            .contains("rstack dev start does not start Flow project steps."),
        "{human:?}"
    );

    let codes = |output: &std::process::Output| {
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!text.contains("private-flow-finding"), "{text}");
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["code"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    for (command, code) in [
        ("test", "rstack.service.flow-test-failed"),
        ("check", "rstack.service.project-refused"),
    ] {
        fs::write(root.join("steps").join(format!("refuse-{command}")), "").unwrap();
        assert_eq!(codes(&check(true, &tool)), [code]);
    }
    assert_eq!(
        codes(&check(true, &scratch.path().join("absent"))),
        ["rstack.service.project-not-checked"]
    );
    assert!(!state.exists());
}

#[test]
fn a_flow_only_service_uses_any_installed_launcher_without_a_product_runtime() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    composed_project(scratch.path());
    let products = DIRECT_SERVICE.find("products:").unwrap();
    fs::write(
        scratch.path().join("service.yaml"),
        format!(
            "{}products:\n  flow: {{projects: {{steps: {{path: steps}}}}}}\n",
            &DIRECT_SERVICE[..products]
        ),
    )
    .unwrap();
    fs::create_dir(scratch.path().join("steps")).unwrap();
    fs::write(scratch.path().join("steps/flow.yaml"), "").unwrap();
    fs::write(scratch.path().join("dev.yaml"), "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\nissuer: https://issuer.example.invalid\naudiences: {}\npeople: {}\njourneyFile: dev-journeys.yaml\n").unwrap();
    fs::write(scratch.path().join("dev-journeys.yaml"), "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys: []\n").unwrap();
    let tool = fake_flow_tool(scratch.path());
    let output = rstack_dev(&state, true)
        .args(["check", utf8(scratch.path())])
        .env_remove("RSTACK_BREG_BIN")
        .env("RSTACK_FLOW_BIN", &tool)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["unstartedFlows"], serde_json::json!(["steps"]));
    for action in ["check", "start"] {
        let missing = rstack_dev(&state, false)
            .env_remove("RSTACK_BREGCTL_BIN")
            .args([action, utf8(scratch.path())])
            .output()
            .unwrap();
        assert_eq!(missing.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&missing.stderr).contains("rstack install"));
    }
    assert!(!state.exists());
}

#[test]
fn check_rejects_competing_native_and_composed_product_lists() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    fs::write(scratch.path().join("service.yaml"), DIRECT_SERVICE).unwrap();

    let output = check(scratch.path(), &state, true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"], "rstack.service.dev-products",
        "{report}"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/products", "{report}");
    assert_eq!(
        report["diagnostics"][0]["source"]["file"],
        utf8(&scratch.path().join("dev.yaml")),
        "{report}"
    );
    assert!(!state.exists());

    let started = start(scratch.path(), &state);
    assert_eq!(started.status.code(), Some(1), "{started:?}");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let message = report["error"]["message"].as_str().unwrap();
    let source = message.lines().next().unwrap();
    assert!(
        source.starts_with("error[rstack.service.dev-products]"),
        "{report}"
    );
    assert!(
        source.contains("dev.yaml:") && source.ends_with(" /products"),
        "{report}"
    );
    assert!(
        message.contains("The service file already declares the development products."),
        "{report}"
    );
    assert!(!state.exists());
}

#[test]
fn check_reports_composed_dev_errors_at_the_authored_settings() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let dev = composed_project(scratch.path())
        .replace("issuer: https://issuer.example.invalid", "issuer: 123");
    fs::write(scratch.path().join("dev.yaml"), &dev).unwrap();

    let output = check(scratch.path(), &state, true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/issuer", "{report}");
    assert_eq!(diagnostic["source"]["line"], 4, "{report}");
    assert!(!state.exists());
}

#[test]
fn check_reads_authored_journeys_without_allocating_run_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n  - id: refusal\n    steps:\n      - id: submit\n        product: breg\n        as: operator\n        method: POST\n        path: /v1/actions/missing\n        body: {issuer: '{{run.issuer}}'}\n        expect: {status: 403}\n",
    );

    let result = check(scratch.path(), &state, true);

    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    assert!(!state.exists());
}

#[test]
fn check_accepts_scoped_null_assertions_but_refuses_null_native_input() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let journey = |body: &str, expected: &str| {
        format!(
            "  - id: nullable\n    steps:\n      - id: compare\n        product: breg\n        as: operator\n        method: POST\n        path: /v1/actions/review-action\n{body}        expect: {expected}\n"
        )
    };
    let expected = "{status: 200, json: {/data: {optional: null, nested: [null, 'null', false]}}}";
    let input = "        body: {input: {name: Ada, owner: operator}}\n";
    authored_journeys(scratch.path(), &journey(input, expected));
    let accepted = check(scratch.path(), &state, true);
    assert!(accepted.status.success(), "{accepted:?}");
    assert!(!state.exists());

    for (body, expected) in [
        ("        body: {optional: null}\n", expected),
        ("        body: null\n", expected),
        ("", "{status: 200, json: null}"),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("state");
        authored_journeys(scratch.path(), &journey(body, expected));
        let refused = check(scratch.path(), &state, true);
        assert!(!refused.status.success(), "{refused:?}");
        let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["diagnostics"][0]["code"], "config.null-value");
        assert!(!state.exists());
    }
}

#[test]
fn check_refuses_duplicate_authored_journeys() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: repeated\n    steps:\n      - {id: first, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n  - id: repeated\n    steps:\n      - {id: second, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    );

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report.to_string().contains("journeys"), "{report}");
    assert!(!state.exists());
}

#[test]
fn check_refuses_a_journey_file_outside_the_project() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    );
    let dev = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
    for outside in ["../dev-journeys.yaml", "/private/tmp/dev-journeys.yaml"] {
        fs::write(
            scratch.path().join("dev.yaml"),
            dev.replace("dev-journeys.yaml", outside),
        )
        .unwrap();

        let result = check(scratch.path(), &state, true);

        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report.to_string().contains("journeyFile"), "{report}");
        assert!(!state.exists());
    }
}

#[test]
fn check_refuses_a_journey_file_symlink_escaping_the_project() {
    let scratch = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    );
    let file = scratch.path().join("dev-journeys.yaml");
    fs::rename(&file, outside.path().join("dev-journeys.yaml")).unwrap();
    symlink(outside.path().join("dev-journeys.yaml"), &file).unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report.to_string().contains("journeyFile"), "{report}");
    assert!(!state.exists());
}

#[cfg(unix)]
#[test]
fn check_refuses_a_backslash_in_an_existing_journey_file_name() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    );
    let source = scratch.path().join("dev-journeys.yaml");
    let backslash = scratch.path().join("tests\\dev-journeys.yaml");
    fs::copy(&source, &backslash).unwrap();
    assert!(backslash.is_file());
    let dev = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
    fs::write(
        scratch.path().join("dev.yaml"),
        dev.replace("dev-journeys.yaml", "tests\\dev-journeys.yaml"),
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report.to_string().contains("journeyFile"), "{report}");
    assert!(!state.exists());
}

#[test]
fn check_refuses_an_inline_journey_or_a_missing_journey_file() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    );
    let plan = scratch.path().join("dev.yaml");
    let authored = fs::read_to_string(&plan).unwrap();
    let inline = "journey:\n  id: inline\n  steps:\n    - {id: list, product: breg, as: operator, method: GET, path: /v1/records/records, expect: {status: 200}}\n";
    for changed in [
        format!("{authored}{inline}"),
        authored.replace("journeyFile: dev-journeys.yaml\n", ""),
    ] {
        fs::write(&plan, changed).unwrap();
        let result = check(scratch.path(), &state, true);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report.to_string().contains("journeyFile"), "{report}");
        assert!(!state.exists());
    }
}

#[test]
fn check_refuses_unknown_journey_members_and_dynamic_references() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: submit\n    steps:\n      - {id: create, product: breg, as: operator, method: POST, path: /v1/actions/missing, body: {issuer: '{{run.issuer}}'}, expect: {status: 400}}\n",
    );
    let file = scratch.path().join("dev-journeys.yaml");
    let authored = fs::read_to_string(&file).unwrap();
    for (changed, expected) in [
        (
            authored.replace("journeys:\n", "unexpected: true\njourneys:\n"),
            "unexpected",
        ),
        (
            authored.replace("run.issuer", "run.unsupported"),
            "earlier capture",
        ),
    ] {
        fs::write(&file, changed).unwrap();
        let result = check(scratch.path(), &state, true);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report.to_string().contains(expected), "{report}");
        assert!(!state.exists());
    }
}

#[test]
fn check_reports_a_capture_union_error_in_the_authored_file() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    authored_journeys(
        scratch.path(),
        "  - id: read\n    steps:\n      - id: list\n        product: breg\n        as: operator\n        method: GET\n        path: /v1/records/records\n        expect: {status: 200}\n        capture: {result: {type: pointer, pointer: /items, surprise: true}}\n",
    );

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["path"], "/journeys/0/steps/0/capture/result/surprise",
        "{report}"
    );
    assert_eq!(diagnostic["source"]["line"], 12, "{report}");
    assert!(diagnostic["source"]["column"].as_u64().unwrap() > 0);
    assert!(!state.exists());
}

#[test]
fn check_accepts_a_project_with_encrypted_fields_without_allocating_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    let registry = scratch.path().join("registry.yaml");
    let source = fs::read_to_string(&registry).unwrap();
    let restricted_record =
        "mutationMode: mutable\n    classification: restricted\n    label: Record\n";
    let encrypted = source
        .replacen("mutationMode: mutable\n    label: Record\n", restricted_record, 1)
        .replacen(
            "- {id: name, type: string, required: true, minimumLength: 1, maximumLength: 100, classification: internal}\n      - {id: owner",
            "- {id: name, type: string, required: true, minimumLength: 1, maximumLength: 100, classification: restricted, encrypted: true}\n      - {id: owner",
            1,
        );
    assert!(
        encrypted.contains(restricted_record),
        "the encrypted fixture must classify its Record type as restricted"
    );
    assert_eq!(encrypted.matches("encrypted: true").count(), 1);
    fs::write(&registry, encrypted).unwrap();

    let result = check(scratch.path(), &state, true);

    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(result.status.success(), "{report}");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert!(!state.exists());
}

#[test]
fn check_and_start_reject_an_unknown_fixture_journey_without_allocating_state() {
    assert_dangling_schema_assignment(
        "schemaTestPeople:\n  \"private/journey~marker\":\n    real-step: operator\n",
        "/schemaTestPeople/private~1journey~0marker/real-step",
        "The schema test assignment names a BReg fixture journey that does not exist.",
        "Set the journey key to a journey defined in tests/journeys.yaml, or remove this assignment.",
    );
}

#[test]
fn check_and_start_reject_an_unknown_fixture_step_without_allocating_state() {
    assert_dangling_schema_assignment(
        "schemaTestPeople:\n  real-journey:\n    \"private/step~marker\": operator\n",
        "/schemaTestPeople/real-journey/private~1step~0marker",
        "The schema test assignment names a BReg fixture step that does not exist in the named journey.",
        "Set the step key to a step defined in that fixture journey, or remove this assignment.",
    );
}

#[test]
fn check_accepts_a_valid_explicit_fixture_assignment_without_allocating_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(
        scratch.path(),
        "schemaTestPeople:\n  real-journey:\n    real-step: operator\n",
    );

    let result = check(scratch.path(), &state, true);

    assert!(result.status.success(), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["status"], "complete");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert!(!state.exists());
}

#[test]
fn implicit_fixture_person_refusals_keep_the_intended_assignment_pointer() {
    for ambiguous in [false, true] {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("state");
        fixture_project(scratch.path(), "");
        let plan = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
        let plan = if ambiguous {
            plan.replace(
                "journeyFile:",
                "  second:\n    subject: second\n    client: second-client\n    roles: [operator]\njourneyFile:",
            )
        } else {
            let fixture = scratch.path().join("tests/journeys.yaml");
            let original = fs::read_to_string(&fixture).unwrap();
            fs::write(
                &fixture,
                original.replace(
                    "claims: {principal: operator}",
                    "claims: {principal: operator, scopes: [registry:other]}",
                ),
            )
            .unwrap();
            plan
        };
        fs::write(scratch.path().join("dev.yaml"), plan).unwrap();

        let result = check(scratch.path(), &state, true);

        let (message, next) = if ambiguous {
            (
                "Step `real-step` of journey `real-journey` in the BReg project's tests/journeys.yaml matches several test people: `operator`, `second`.",
                "Name the person the step acts as, for example `actor: operator` on the step.",
            )
        } else {
            (
                "Step `real-step` of journey `real-journey` in the BReg project's tests/journeys.yaml uses access profile `operator`, but differs in claims.scopes from `operator`.",
                "Set the step's claims.scopes to exactly the scopes `operator` requires.",
            )
        };
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(
            diagnostic["path"],
            "/schemaTestPeople/real-journey/real-step"
        );
        assert_eq!(diagnostic["message"], message);
        assert_eq!(diagnostic["suggestedAction"], next);
        assert!(!state.exists());
    }
}

#[test]
fn check_and_start_report_an_explicit_assignment_with_no_fixture_file() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(
        scratch.path(),
        "schemaTestPeople:\n  real-journey:\n    real-step: operator\n",
    );
    fs::remove_file(scratch.path().join("tests/journeys.yaml")).unwrap();

    let checked = check(scratch.path(), &state, true);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/schemaTestPeople");
    assert_eq!(
        diagnostic["message"],
        "The BReg fixture journeys file is missing, unreadable, or outside the BReg product project."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Create a readable tests/journeys.yaml inside the BReg product project, or remove schemaTestPeople."
    );
    assert!(!state.exists());

    let started = start(scratch.path(), &state);

    assert_eq!(started.status.code(), Some(1), "{started:?}");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains("/schemaTestPeople"), "{error}");
    assert!(
        error.contains("fixture journeys file is missing"),
        "{error}"
    );
    assert!(
        error.contains("Create a readable tests/journeys.yaml"),
        "{error}"
    );
    assert!(!state.exists());
}

#[test]
fn check_and_start_refuse_a_breg_project_with_no_fixture_file() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    fs::remove_file(scratch.path().join("tests/journeys.yaml")).unwrap();

    let checked = check(scratch.path(), &state, true);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/breg/projects/breg/path");
    let message = diagnostic["message"].as_str().unwrap();

    let started = start(scratch.path(), &state);

    assert_eq!(started.status.code(), Some(1), "{started:?}");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains(message), "{error}");
    assert!(!state.exists());
}

#[test]
fn check_and_start_refuse_a_fixture_symlink_outside_the_breg_project() {
    let scratch = tempfile::tempdir().unwrap();
    let sibling = tempfile::tempdir_in(scratch.path()).unwrap();
    let state = scratch.path().join("state");
    fixture_project(sibling.path(), "");
    project(scratch.path(), "");
    fs::create_dir(scratch.path().join("breg")).unwrap();
    fs::write(scratch.path().join("breg/registry.yaml"), "fixture\n").unwrap();
    let plan = fs::read_to_string(scratch.path().join("dev.yaml"))
        .unwrap()
        .replace(
            "breg: {projects: {breg: {path: .}}}",
            "breg: {projects: {breg: {path: breg}}}",
        );
    fs::write(scratch.path().join("dev.yaml"), plan).unwrap();
    fs::create_dir(scratch.path().join("breg/tests")).unwrap();
    std::os::unix::fs::symlink(
        sibling.path().join("tests/journeys.yaml"),
        scratch.path().join("breg/tests/journeys.yaml"),
    )
    .unwrap();

    let checked = check(scratch.path(), &state, true);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/breg/projects/breg/path");
    assert_eq!(
        diagnostic["message"],
        "The BReg fixture journeys file must be a readable regular file inside the BReg product project."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Place tests/journeys.yaml inside the BReg product project without linking it outside that project."
    );
    assert!(!state.exists());

    let started = start(scratch.path(), &state);

    assert_eq!(started.status.code(), Some(1), "{started:?}");
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(
        error.contains("/products/breg/projects/breg/path"),
        "{error}"
    );
    assert!(error.contains("fixture journeys file must be"), "{error}");
    assert!(error.contains("without linking it outside"), "{error}");
    assert!(!state.exists());
}

#[test]
fn check_reports_an_invalid_fixture_as_an_actionable_plan_refusal() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(
        scratch.path(),
        "schemaTestPeople:\n  real-journey:\n    real-step: operator\n",
    );
    fs::create_dir_all(scratch.path().join("tests")).unwrap();
    fs::write(
        scratch.path().join("tests/journeys.yaml"),
        "not a fixture\n",
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/schemaTestPeople");
    assert_eq!(
        diagnostic["message"],
        "The BReg fixture journeys file is not valid."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Run `rstack breg check` for authored diagnostics, then correct tests/journeys.yaml."
    );
    assert!(!state.exists());
}

#[test]
fn check_reports_an_oversized_fixture_as_an_actionable_plan_refusal() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(
        scratch.path(),
        "schemaTestPeople:\n  real-journey:\n    real-step: operator\n",
    );
    fs::create_dir_all(scratch.path().join("tests")).unwrap();
    fs::write(
        scratch.path().join("tests/journeys.yaml"),
        vec![b' '; 1024 * 1024 + 1],
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/schemaTestPeople");
    assert_eq!(
        diagnostic["message"],
        "The BReg fixture journeys file is unreadable or exceeds the 1 MiB limit."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Make tests/journeys.yaml readable and no larger than 1 MiB, then run the check again."
    );
    assert!(!state.exists());
}

#[test]
fn check_refuses_a_breg_project_directory_that_resolves_outside_the_project() {
    let scratch = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    fs::create_dir(outside.path().join("tests")).unwrap();
    fs::write(
        outside.path().join("tests/journeys.yaml"),
        include_str!("../../../products/breg/examples/minimal/tests/journeys.yaml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        scratch.path().join("registry.yaml"),
        outside.path().join("registry.yaml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), scratch.path().join("linked-breg")).unwrap();
    let plan = fs::read_to_string(scratch.path().join("dev.yaml"))
        .unwrap()
        .replace(
            "breg: {projects: {breg: {path: .}}}",
            "breg: {projects: {breg: {path: linked-breg}}}",
        );
    fs::write(scratch.path().join("dev.yaml"), plan).unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/breg/projects/breg/path");
    assert_eq!(
        diagnostic["message"],
        "This path must resolve to a directory inside the workspace."
    );
    assert!(!state.exists());
}

#[test]
fn check_refuses_an_unknown_plan_field_without_allocating_run_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "unexpected: true\n");

    let result = check(scratch.path(), &state, true);

    assert!(!result.status.success(), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["diagnostics"][0]["code"], "config.unknown-key");
    assert_eq!(report["diagnostics"][0]["path"], "/unexpected");
    assert!(!state.exists());
}

#[test]
fn legacy_authored_grants_point_to_roles_and_the_service_file() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    let dev = scratch.path().join("dev.yaml");
    let authored = fs::read_to_string(&dev).unwrap();
    fs::write(
        &dev,
        authored.replace(
            "roles: [operator]",
            "grants: {breg: {profile: legacy-profile-canary, scopes: []}}",
        ),
    )
    .unwrap();
    let output = check(scratch.path(), &state, true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "config.removed-key");
    assert_eq!(diagnostic["path"], "/people/operator/grants");
    let remedy = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(
        remedy.contains("roles") && remedy.contains("service.yaml"),
        "{diagnostic}"
    );
    assert!(!diagnostic.to_string().contains("legacy-profile-canary"));
    assert!(!state.exists());
}

#[test]
fn old_kind_is_refused_with_the_new_name() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    let plan = fs::read_to_string(scratch.path().join("dev.yaml")).unwrap();
    let (_, members) = plan.split_once("issuer:").unwrap();
    fs::write(
        scratch.path().join("dev.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/breg/project-dev/v1alpha1\nkind: BRegProjectDev\nissuer:{members}"
        ),
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert!(!result.status.success(), "{result:?}");
    let report = String::from_utf8_lossy(&result.stdout);
    assert!(report.contains("RStackDev"), "{report}");
    assert!(!state.exists());
}

#[test]
fn check_refuses_the_retired_product_list_in_dev_yaml() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "");
    let dev = scratch.path().join("dev.yaml");
    let mapping = "products:\n  breg: {projects: {breg: {path: .}}}\n";
    let text = fs::read_to_string(&dev).unwrap();
    assert!(text.contains(mapping), "{text}");
    fs::write(
        &dev,
        text.replace(
            mapping,
            "products:\n  - {product: breg, project: ., audience: registry}\n",
        ),
    )
    .unwrap();

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.products-list", "{report}");
    assert_eq!(diagnostic["path"], "/products", "{report}");
    assert_eq!(diagnostic["source"]["file"], utf8(&dev), "{report}");
    assert!(diagnostic["source"]["line"].is_u64(), "{report}");
    assert!(!state.exists());
}

#[test]
fn check_renders_both_locations_of_a_duplicate_key() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(scratch.path(), "issuer: https://second.example.invalid\n");

    let result = check(scratch.path(), &state, false);

    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    let human = String::from_utf8(result.stderr).unwrap();
    assert!(human.starts_with("error[yaml.duplicate-key] "), "{human}");
    assert!(human.contains("dev.yaml:15:1 /issuer"), "{human}");
    assert!(human.contains("dev.yaml:4:1 /issuer"), "{human}");
    assert!(
        human.contains("next: Keep one definition of the key."),
        "{human}"
    );
    assert!(!human.contains("second.example.invalid"));
    assert!(!state.exists());
}

#[test]
fn check_distinguishes_unavailable_input_from_an_invalid_plan() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "rstack.dev.check-unavailable"
    );
    assert!(!state.exists());
}

#[test]
fn check_reports_an_actionable_value_free_poll_relationship() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    semantic_project(
        scratch.path(),
        "breg",
        "        poll: {maximumWaitMilliseconds: 173, pollIntervalMilliseconds: 211}\n",
    );

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-scenarios");
    assert_eq!(
        diagnostic["path"],
        "/journeys/0/steps/0/poll/pollIntervalMilliseconds"
    );
    assert_eq!(
        diagnostic["message"],
        "The poll interval must not exceed the maximum wait."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Set pollIntervalMilliseconds to no more than maximumWaitMilliseconds."
    );
    let output = String::from_utf8(result.stdout).unwrap();
    for supplied in [
        "173",
        "211",
        "private-audience-marker",
        "private-client-marker",
    ] {
        assert!(!output.contains(supplied), "leaked {supplied}: {output}");
    }
    assert!(!state.exists());
}

#[test]
fn semantic_diagnostic_escapes_authored_mapping_keys_only_in_its_pointer() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    project(
        scratch.path(),
        "schemaTestPeople:\n  \"private/journey~marker\":\n    \"private/step~marker\": private-person-marker\n",
    );

    let result = check(scratch.path(), &state, true);

    assert_eq!(result.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["path"],
        "/schemaTestPeople/private~1journey~0marker/private~1step~0marker"
    );
    assert_eq!(
        diagnostic["message"],
        "The schema test assignment must name a person with a BReg grant."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Set this assignment to a test person that has a BReg grant."
    );
    for member in ["message", "suggestedAction"] {
        let text = diagnostic[member].as_str().unwrap();
        for supplied in [
            "private/journey~marker",
            "private/step~marker",
            "private-person-marker",
        ] {
            assert!(!text.contains(supplied), "leaked {supplied}: {text}");
        }
    }
    assert!(!state.exists());
}

#[test]
fn dev_check_reports_unknown_products_in_unassigned_service_roles() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    semantic_project(scratch.path(), "breg", "");
    for (product, code) in [("casework", 0), ("partner", 0), ("unknown-role-product", 1)] {
        service(
            scratch.path(),
            &format!(
                "  operator: {{actorKind: service, accessProfiles: {{breg: [operator]}}}}\n  unused:\n    actorKind: human\n    accessProfiles:\n      {product}: [private-profile-marker]\n"
            ),
        );
        let checked = check(scratch.path(), &state, true);
        assert_eq!(checked.status.code(), Some(code), "{checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        if code == 1 {
            let [diagnostic] = report["diagnostics"].as_array().unwrap().as_slice() else {
                panic!("expected one service reference diagnostic: {report}");
            };
            assert_eq!(diagnostic["code"], "identity.deployment.unknown-product");
            assert_eq!(diagnostic["artifact"], "RStackService");
            assert_eq!(
                diagnostic["path"],
                "/roles/unused/accessProfiles/unknown-role-product"
            );
            assert_eq!(
                diagnostic["source"]["file"],
                utf8(&scratch.path().join("service.yaml"))
            );
            assert_eq!(diagnostic["source"]["line"], 8);
            assert_eq!(diagnostic["source"]["column"], 7);
            assert_eq!(
                diagnostic["suggestedAction"],
                "Use a recognized product key in service.yaml or remove this reference."
            );
            assert!(!diagnostic.to_string().contains("private-profile-marker"));
        }
        assert!(!state.exists());
    }
}

#[test]
fn start_reports_an_actionable_value_free_role_for_an_unstarted_product() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    semantic_project(scratch.path(), "casework", "");

    let checked = check(scratch.path(), &state, true);
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "identity.deployment.unknown-product");
    assert_eq!(
        diagnostic["path"],
        "/roles/operator/accessProfiles/casework"
    );
    assert!(diagnostic["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("/service.yaml"));
    assert_eq!(
        diagnostic["suggestedAction"],
        "List this product in dev.yaml if supported, or change the role in service.yaml."
    );
    assert!(!diagnostic.to_string().contains("private-profile-marker"));
    assert!(!state.exists());

    let result = start(scratch.path(), &state);

    assert_eq!(result.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains("service.yaml"), "{error}");
    assert!(
        error.contains("/roles/operator/accessProfiles/casework"),
        "{error}"
    );
    assert!(
        error.contains("The role names a product with no identity facts."),
        "{error}"
    );
    assert!(
        error.contains(
            "List this product in dev.yaml if supported, or change the role in service.yaml."
        ),
        "{error}"
    );
    for supplied in [
        "private-audience-marker",
        "private-subject-marker",
        "private-client-marker",
        "private-profile-marker",
    ] {
        assert!(!error.contains(supplied), "leaked {supplied}: {error}");
    }
    assert!(!state.exists());
}

#[test]
fn start_rejects_a_role_with_no_breg_profile_facts_before_allocating_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fs::write(
        scratch.path().join("registry.yaml"),
        include_str!("../../../products/breg/examples/minimal/registry.yaml"),
    )
    .unwrap();
    fs::create_dir(scratch.path().join("tests")).unwrap();
    fs::write(
        scratch.path().join("tests/journeys.yaml"),
        include_str!("../../../products/breg/examples/minimal/tests/journeys.yaml"),
    )
    .unwrap();
    service(
        scratch.path(),
        concat!(
            "  editor: {actorKind: human, claims: [jurisdiction], accessProfiles: {breg: [directory-editor]}}\n",
            "  unused: {actorKind: service, accessProfiles: {breg: [private-profile-marker]}}\n",
        ),
    );
    fs::write(
        scratch.path().join("dev.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\n\
kind: RStackDev\n\
issuer: https://issuer.example.invalid\n\
products:\n  breg: {projects: {breg: {path: .}}}\naudiences:\n  breg: registry\n\
people:\n  editor:\n    subject: editor\n    client: editor-client\n    roles: [editor]\n    claims: {breg: {jurisdiction: zone-a}}\n  unused:\n    subject: unused\n    client: unused-client\n    roles: [unused]\n\
journeyFile: dev-journeys.yaml\n",
    )
    .unwrap();
    fs::write(
        scratch.path().join("dev-journeys.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - id: smoke\n    steps:\n      - {id: read, product: breg, as: editor, method: GET, path: /v1/records/records, expect: {status: 200}}\n",
    )
    .unwrap();

    let checked = check(scratch.path(), &state, true);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "identity.deployment.unknown-profile");
    assert_eq!(diagnostic["path"], "/roles/unused/accessProfiles/breg");
    assert!(diagnostic["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("/service.yaml"));
    assert_eq!(
        diagnostic["message"],
        "The product declares no identity facts for this access profile."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Use a profile declared in the product's identity facts."
    );
    assert!(!checked
        .stdout
        .windows(22)
        .any(|value| value == b"private-profile-marker"));
    assert!(!state.exists());

    let result = start(scratch.path(), &state);

    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains("service.yaml"), "{error}");
    assert!(
        error.contains("/roles/unused/accessProfiles/breg"),
        "{error}"
    );
    assert!(
        error.contains("The product declares no identity facts for this access profile."),
        "{error}"
    );
    assert!(
        error.contains("Use a profile declared in the product's identity facts."),
        "{error}"
    );
    assert!(!error.contains("private-profile-marker"), "{error}");
    assert!(!state.exists());
}

#[test]
fn dev_check_uses_service_review_wiring_for_abbreviated_bindings() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    copy_tree(
        &example_project("breg/acceptance/reviewed-evidence-journey"),
        &project,
    );
    let tool = host("caseworkctl");
    let check = || check_with_casework_tool(&project, &state, &tool);

    let legacy = check();
    assert!(legacy.status.success(), "{legacy:?}");

    let read = |file: &std::path::Path| {
        registry_platform_yaml::Reader::new(utf8(file))
            .scan(&fs::read(file).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    let dev_file = project.join("dev.yaml");
    let service_file = project.join("service.yaml");
    let mut dev = read(&dev_file);
    let mut service = read(&service_file);
    service["products"] = dev.as_object_mut().unwrap().remove("products").unwrap();
    fs::write(service_file, serde_norway::to_string(&service).unwrap()).unwrap();
    for (binding, field) in [
        ("bregReviewAuthority", "id"),
        ("caseworkContextProvider", "id"),
        ("caseworkContextProvider", "action"),
    ] {
        assert!(dev["bindings"][binding]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .is_some());
    }
    fs::write(&dev_file, serde_norway::to_string(&dev).unwrap()).unwrap();

    let migrated = check();
    assert!(migrated.status.success(), "{migrated:?}");
    assert!(migrated.stderr.is_empty(), "{migrated:?}");
    assert!(!state.exists());

    dev["bindings"]["bregReviewAuthority"]["producer"] = "untrusted-producer".into();
    fs::write(&dev_file, serde_norway::to_string(&dev).unwrap()).unwrap();
    let refused = check();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "rstack.service.review-binding"
    );
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/bindings/bregReviewAuthority/producer"
    );
    assert!(!state.exists());
}

#[test]
fn dev_refuses_the_task_authority_casework_requires_before_provisioning() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    copy_tree(
        &example_project("breg/acceptance/reviewed-evidence-journey"),
        &project,
    );
    let tool = scratch.path().join("caseworkctl");
    symlink(
        host("caseworkctl"),
        scratch.path().join("caseworkctl-native"),
    )
    .unwrap();
    write_executable(
        &tool,
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 6 && $3 == check && $5 == --runtime-config ]]; then
	"${0%/*}/caseworkctl-native" "$@" | tee "${0%/*}/casework-check.json"
else
	exec "${0%/*}/caseworkctl-native" "$@"
fi
"#,
        0o700,
    );

    let accepted = check_with_casework_tool(&project, &state, &tool);
    assert!(accepted.status.success(), "{accepted:?}");
    assert!(accepted.stderr.is_empty(), "{accepted:?}");
    assert!(!state.exists());

    let policy = project.join("casework/casework.yaml");
    let authored = fs::read_to_string(&policy).unwrap();
    fs::write(
        &policy,
        format!(
            "{authored}{}",
            r#"
teams:
  review-team:
    label: Review team
    serves: [reviews]
    memberProfiles: [staff]
    supervisorProfiles: [supervisor]
taskTemplates:
  synthetic-booking:
    version: "1"
    label: Book an appointment
    eligibleTeams: [review-team]
    eligibleProfiles: [staff]
    source: registry
    reviewPolicies: [status-review]
    agent: {issuer: https://issuer.example.test, subject: synthetic-agent-marker}
    client: producer
    resource: urn:synthetic:booking-marker
    scopes: [booking:read]
    purpose: review
    bounds:
      type: booking
      permissions:
        - {service: status-review, location: review-desk, actions: [appointment.create]}
    subjects: {}
    lifetimeSeconds: 900
"#
        ),
    )
    .unwrap();
    // The role facts reader can use an authored authority. The dev runtime
    // renderer supplies neither its configuration nor its signing key.
    fs::write(
        project.join("casework/runtime.yaml"),
        r#"taskAuthority:
  issuer: https://synthetic-authority-marker.example.test
  exchangeAudience: urn:synthetic:task-exchange
  signingKeyRef: secret:file/synthetic-signing-key-marker
  statusClients: {}
"#,
    )
    .unwrap();

    let checked = check_with_casework_tool(&project, &state, &tool);
    let owner: serde_json::Value =
        serde_json::from_slice(&fs::read(scratch.path().join("casework-check.json")).unwrap())
            .unwrap();
    assert_eq!(owner["status"], "domain-refusal", "{owner}");
    assert!(
        owner["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["severity"] == "error"
                    && finding["artifact"] == "CaseworkRuntimeConfig"
                    && finding["code"] == "casework.runtime.invalid-task-authority"
                    && finding["path"] == "/taskAuthority"
            }),
        "{owner}"
    );

    let message = "Casework requires taskAuthority for this project, and the development runner cannot supply it.";
    let remedy = "Select a Casework project without taskTemplates for this run, or deploy Casework with its own configured task authority.";
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    assert!(checked.stderr.is_empty(), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal", "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-plan", "{report}");
    assert_eq!(diagnostic["path"], "/products/casework/path", "{report}");
    assert_eq!(diagnostic["message"], message, "{report}");
    assert_eq!(diagnostic["suggestedAction"], remedy, "{report}");

    let started = start_with_casework_tool(&project, &state, &tool);
    assert_eq!(started.status.code(), Some(1), "{started:?}");
    assert!(started.stderr.is_empty(), "{started:?}");
    let start_report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&start_report, "domain");
    let failure = start_report["error"]["message"].as_str().unwrap();
    assert!(failure.contains(message), "{start_report}");
    assert!(failure.contains(remedy), "{start_report}");
    for canary in [
        "synthetic-agent-marker",
        "booking-marker",
        "synthetic-authority-marker",
        "synthetic-signing-key-marker",
    ] {
        assert!(!report.to_string().contains(canary), "{report}");
        assert!(!start_report.to_string().contains(canary), "{start_report}");
    }
    assert!(!state.exists());
}

#[test]
fn native_dev_review_wiring_pins_the_policy_and_respects_the_authored_producer() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    copy_tree(
        &example_project("breg/acceptance/reviewed-evidence-journey"),
        &project,
    );
    let breg = project.join("registry");
    let casework = project.join("casework");
    let bregctl = host("bregctl");
    let caseworkctl = host("caseworkctl");
    let check = || check_with_casework_tool(&project, &state, &caseworkctl);
    let assert_checked = |output: std::process::Output| {
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "complete", "{report}");
        assert!(!state.exists());
    };
    assert_checked(check());

    let explain_policy = || {
        let output = Command::new(&caseworkctl)
            .args(["--format", "json", "explain"])
            .arg(&casework)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "complete", "{report}");
        assert_eq!(
            report["reviewPolicies"][0]["binding"]["id"],
            "status-review"
        );
        report
    };
    let export_context = |destination| {
        let output_dir = scratch.path().join(destination);
        let output = Command::new(&bregctl)
            .args(["--format", "json", "generate", "schemas"])
            .arg(&breg)
            .arg("--output")
            .arg(&output_dir)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let exports = output_dir.join("generated/review-context-schemas");
        (
            fs::read(exports.join("index.json")).unwrap(),
            fs::read(exports.join("correct-status.schema.json")).unwrap(),
        )
    };
    let original_policy = explain_policy();
    let original_context = export_context("original-schemas");
    assert_eq!(
        original_context.1,
        fs::read(casework.join("schemas/status.schema.json")).unwrap()
    );

    let casework_file = casework.join("casework.yaml");
    let authored_casework = fs::read_to_string(&casework_file).unwrap();
    assert!(authored_casework.contains("deploymentRef: registry\n"));
    let distinct_ref = authored_casework.replacen(
        "deploymentRef: registry\n",
        "deploymentRef: registry-runtime-slot\n",
        1,
    );
    fs::write(&casework_file, &distinct_ref).unwrap();
    let explained = explain_policy();
    assert_eq!(explained["contextProviders"][0]["id"], "registry");
    assert_eq!(
        explained["contextProviders"][0]["deploymentRef"],
        "registry-runtime-slot"
    );
    assert_ne!(
        explained["reviewPolicies"][0]["binding"]["digest"],
        original_policy["reviewPolicies"][0]["binding"]["digest"]
    );
    assert_eq!(
        explained["reviewPolicies"][0]["context"],
        original_policy["reviewPolicies"][0]["context"]
    );

    let registry_file = breg.join("registry.yaml");
    let authored_registry = fs::read_to_string(&registry_file).unwrap();
    let pin_policy = |explanation: &serde_json::Value| {
        let binding = &explanation["reviewPolicies"][0]["binding"];
        let version = binding["version"].as_str().unwrap();
        let digest = binding["digest"].as_str().unwrap();
        let selection = "          policy:\n            id: status-review\n";
        assert!(authored_registry.contains(selection));
        fs::write(
            &registry_file,
            authored_registry.replacen(
                selection,
                &format!(
                    "{selection}            version: {version:?}\n            digest: {digest:?}\n"
                ),
                1,
            ),
        )
        .unwrap();
    };
    pin_policy(&explained);
    assert_eq!(export_context("pinned-schemas"), original_context);

    let read = |file: &std::path::Path| {
        registry_platform_yaml::Reader::new(utf8(file))
            .scan(&fs::read(file).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    let dev_file = project.join("dev.yaml");
    let service_file = project.join("service.yaml");
    let mut dev = read(&dev_file);
    let mut service = read(&service_file);
    service["products"] = dev.as_object_mut().unwrap().remove("products").unwrap();
    fs::write(service_file, serde_norway::to_string(&service).unwrap()).unwrap();
    dev["bindings"] = serde_json::json!({
        "bregReviewAuthority": {"producer": "registry", "identity": "producer"},
        "caseworkContextProvider": {"identity": "context-status"},
    });
    fs::write(&dev_file, serde_norway::to_string(&dev).unwrap()).unwrap();
    assert_checked(check());

    // Keep the strict selection exact while changing the real producer's issuer.
    let other_issuer = "https://different-producer.example.test";
    let producer_issuer = "    issuer: https://issuer.example.test\n";
    assert!(distinct_ref.contains(producer_issuer));
    fs::write(
        &casework_file,
        distinct_ref.replacen(producer_issuer, &format!("    issuer: {other_issuer}\n"), 1),
    )
    .unwrap();
    let refused_policy = explain_policy();
    assert_eq!(
        refused_policy["trustedProducers"][0]["issuer"],
        other_issuer
    );
    pin_policy(&refused_policy);

    let refused = check();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stderr.is_empty(), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let code = "rstack.service.review-binding";
    let message =
        "The fixed development issuer must match the selected Casework producer's issuer.";
    assert_eq!(report["status"], "domain-refusal", "{report}");
    assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
    assert_eq!(report["diagnostics"][0]["path"], "/issuer", "{report}");
    assert_eq!(report["diagnostics"][0]["message"], message, "{report}");
    assert!(report["diagnostics"][0]["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("/dev.yaml"));
    assert!(!report.to_string().contains(other_issuer));
    assert!(!state.exists());

    let refused = start_with_casework_tool(&project, &state, &caseworkctl);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stderr.is_empty(), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    let error = report["error"]["message"].as_str().unwrap();
    for expected in ["dev.yaml", code, "/issuer", message] {
        assert!(error.contains(expected), "{report}");
    }
    assert!(!report.to_string().contains(other_issuer));
    assert!(!state.exists());
}

#[test]
fn check_and_start_resolve_casework_profiles_and_bindings_with_the_owning_report() {
    for (profile, bindings, path, message, action, supplied) in [
        (
            "private-profile-marker",
            "",
            "/roles/reviewer/accessProfiles/casework",
            "The product declares no identity facts for this access profile.",
            "Use a profile declared in the product's identity facts.",
            "private-profile-marker",
        ),
        (
            "reviewer",
            "bindings:\n  bregReviewAuthority: {id: local-review, producer: private-producer-marker, identity: reviewer}\n",
            "/bindings/bregReviewAuthority/producer",
            "The BReg review producer does not name a trusted producer in the Casework project.",
            "Set producer to a trusted producer defined by the Casework project.",
            "private-producer-marker",
        ),
        (
            "reviewer",
            "bindings:\n  caseworkContextProvider: {id: private-provider-marker, identity: operator, action: review-action}\n",
            "/bindings/caseworkContextProvider/id",
            "The Casework context provider ID does not name a context provider in the Casework project.",
            "Set id to a context provider defined by the Casework project.",
            "private-provider-marker",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("state");
        let tool = casework_reference_project(scratch.path(), profile, bindings);

        let checked = check_with_casework_tool(scratch.path(), &state, &tool);

        assert_eq!(checked.status.code(), Some(1), "{checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        assert_eq!(report["status"], "domain-refusal");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["path"], path);
        assert_eq!(diagnostic["message"], message);
        assert_eq!(diagnostic["suggestedAction"], action);
        assert!(!diagnostic.to_string().contains(supplied));
        assert!(!state.exists());

        let started = start_with_casework_tool(scratch.path(), &state, &tool);

        assert_eq!(started.status.code(), Some(1), "{started:?}");
        let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
        assert_error_envelope(&report, "domain");
        let error = report["error"]["message"].as_str().unwrap();
        assert!(error.contains(path), "{error}");
        assert!(error.contains(message), "{error}");
        assert!(error.contains(action), "{error}");
        assert!(!error.contains(supplied), "{error}");
        assert!(!state.exists());
    }
}

#[test]
fn browser_run_issuer_checks_both_bindings_before_start_requires_application_root() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let tool = casework_reference_project(
        scratch.path(),
        "reviewer",
        concat!(
            "bindings:\n",
            "  bregReviewAuthority: {id: local-review, producer: review-producer, identity: reviewer}\n",
            "  caseworkContextProvider: {id: proposal-context, identity: operator, action: review-action}\n",
        ),
    );
    let dev = scratch.path().join("dev.yaml");
    let plan = fs::read_to_string(&dev)
        .unwrap()
        .replace("issuer: https://issuer.example.invalid", "issuer: run");
    fs::write(&dev, format!(
        "{plan}\napplication:\n  client: browser-client\n  callbackPath: /callback\n  healthPath: /health\n  entry: dist/main.js\n  prepare: dist/prepare.js\n  checker: dist/check.js\n  deployment: deployment.json\n  configSchema: example/host-run/v1\n  configEnvironment: HOST_CONFIG\n  prepareVersion: example-prepare 1.0\n"
    )).unwrap();
    fs::write(scratch.path().join("deployment.json"), "{}").unwrap();
    // This double checks the exact runtime input delivered to the owning
    // Casework CLI; the BReg binding is checked by its real product reader.
    let script = fs::read_to_string(&tool).unwrap().replace(
        "  [[ $# -eq 6 && $5 == --runtime-config && -f $6 ]]",
        concat!(
            "  [[ $# -eq 6 && $5 == --runtime-config && -f $6 ]]\n",
            "  grep -qE '^[[:blank:]]+issuer: http://127[.]0[.]0[.]1:1$' \"$6\"\n",
            "  grep -qE '^[[:blank:]]+clientAssertionAudience: http://127[.]0[.]0[.]1:1$' \"$6\"",
        ),
    );
    fs::write(&tool, script).unwrap();
    let checked = check_with_casework_tool(scratch.path(), &state, &tool);
    assert!(checked.status.success(), "{checked:?}");
    assert!(!state.exists());
    let started = start_with_casework_tool(scratch.path(), &state, &tool);
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--application-root"),
        "{report}"
    );
    assert!(!state.exists());
}

#[test]
fn check_refuses_binding_configuration_the_products_would_refuse_at_the_plan_field() {
    for (plan_edit, from, to, path, message) in [
        (
            "scope",
            "    roles: [reviewer]",
            "    roles: [reviewer]\n    tokenFixtures: {casework: {scopes: ['casework:\"quoted\"']}}",
            "/people/reviewer/roles",
            "may only narrow derived scopes",
        ),
        (
            "audience",
            "breg: \"urn:example:registry\"",
            "breg: registry",
            "/audiences/breg",
            "Casework refuses",
        ),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("state");
        let tool = casework_reference_project(
            scratch.path(),
            "reviewer",
            concat!(
                "bindings:\n",
                "  bregReviewAuthority: {id: local-review, producer: review-producer, identity: reviewer}\n",
                "  caseworkContextProvider: {id: proposal-context, identity: operator, action: review-action}\n",
            ),
        );
        let dev = scratch.path().join("dev.yaml");
        let text = fs::read_to_string(&dev).unwrap();
        assert!(text.contains(from), "{plan_edit}: {text}");
        fs::write(&dev, text.replace(from, to)).unwrap();

        let checked = check_with_casework_tool(scratch.path(), &state, &tool);

        assert_eq!(checked.status.code(), Some(1), "{plan_edit}: {checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        assert_eq!(report["status"], "domain-refusal", "{plan_edit}");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["path"], path, "{plan_edit}: {diagnostic}");
        assert!(
            diagnostic["message"].as_str().unwrap().contains(message),
            "{plan_edit}: {diagnostic}"
        );
        assert!(!state.exists(), "{plan_edit}");
    }
}

#[test]
fn check_refuses_a_context_provider_binding_with_the_rule_caseworkctl_check_names() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let tool = casework_reference_project(
        scratch.path(),
        "reviewer",
        "bindings:\n  caseworkContextProvider: {id: proposal-context, identity: operator, action: review-action}\n",
    );
    let dev = scratch.path().join("dev.yaml");
    let text = fs::read_to_string(&dev).unwrap();
    fs::write(
        &dev,
        text.replace("breg: \"urn:example:registry\"", "breg: registry"),
    )
    .unwrap();

    let checked = check_with_casework_tool(scratch.path(), &state, &tool);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/audiences/breg");
    assert_eq!(
        diagnostic["message"],
        "Casework refuses the binding configuration the run writes from this value: \
contextProviders.proposal-context.resource: the resource must be one absolute URI without a \
fragment or userinfo."
    );
    assert!(!state.exists());

    // A helper that cannot check the configuration is unavailable, not a
    // refusal of the plan.
    fs::rename(&tool, scratch.path().join("caseworkctl-reference")).unwrap();
    write_executable(
        &tool,
        concat!(
            "#!/usr/bin/env bash\n",
            "set -euo pipefail\n",
            "if [[ $3 == check ]]; then\n",
            "  printf '%s\\n' '",
            "{\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
            "\"kind\":\"CaseworkReport\",\"command\":\"check\",\"status\":\"domain-refusal\",\"ok\":false,",
            "\"diagnostics\":[{\"severity\":\"error\",\"code\":\"config.unknown-key\",",
            "\"artifact\":\"CaseworkRuntimeConfig\",\"path\":\"/listener\",",
            "\"message\":\"The key is not part of this format.\",",
            "\"suggestedAction\":\"Remove the key.\"}]}'\n",
            "  exit 1\n",
            "fi\n",
            "exec \"${0%/*}/caseworkctl-reference\" \"$@\"\n",
        ),
        0o700,
    );

    let unavailable = check_with_casework_tool(scratch.path(), &state, &tool);

    assert_eq!(unavailable.status.code(), Some(3), "{unavailable:?}");
    let report: serde_json::Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/casework/path");
    assert_eq!(
        diagnostic["message"],
        "The selected `caseworkctl` helper could not check the Casework configuration the run writes: caseworkctl check did not report a result for the binding."
    );
    assert!(!state.exists());
}

#[test]
fn check_refuses_a_status_profile_the_context_provider_policy_does_not_name() {
    let bindings = "bindings:\n  caseworkContextProvider: {id: proposal-context, identity: operator, action: review-action}\n";
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let tool = casework_reference_project(scratch.path(), "reviewer", bindings);
    fake_casework_tool_with_status_profile(scratch.path(), "another-status-profile");

    let checked = check_with_casework_tool(scratch.path(), &state, &tool);

    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/people/operator/roles");
    assert!(!diagnostic.to_string().contains("another-status-profile"));
    assert!(!state.exists());

    let started = start_with_casework_tool(scratch.path(), &state, &tool);
    assert_eq!(started.status.code(), Some(1), "{started:?}");
    assert!(!state.exists());

    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let tool = casework_reference_project(scratch.path(), "reviewer", bindings);
    let checked = check_with_casework_tool(scratch.path(), &state, &tool);
    assert_eq!(checked.status.code(), Some(0), "{checked:?}");
}

#[test]
fn check_distinguishes_an_unavailable_casework_helper_from_an_invalid_project() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let tool = casework_reference_project(scratch.path(), "reviewer", "");

    // `check` needs only its host, so the launcher runs it without the
    // Casework tool and the runner reports that tool at its plan entry.
    let unavailable = check(scratch.path(), &state, true);

    assert_eq!(unavailable.status.code(), Some(3), "{unavailable:?}");
    let report: serde_json::Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/casework/path");
    assert_eq!(diagnostic["code"], "rstack.dev.check-unavailable");
    assert_eq!(
        diagnostic["source"]["file"],
        utf8(&scratch.path().join("dev.yaml")),
        "{report}"
    );
    assert!(diagnostic["source"]["line"].is_u64(), "{report}");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("identity facts"),
        "{diagnostic}"
    );
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("RSTACK_CASEWORKCTL_BIN"),
        "{diagnostic}"
    );
    assert!(!state.exists());

    fs::write(
        &tool,
        format!("#!/usr/bin/env bash\nset -euo pipefail\n{CASEWORK_FACTS_COMMAND}") + concat!(
            "printf '%s\\n' '",
            "{\"ok\":false,\"command\":\"explain\",\"status\":\"operational-failure\",",
            "\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
            "\"kind\":\"CaseworkReport\",\"version\":\"0.46.1-dev\",",
            "\"diagnostics\":[{\"severity\":\"error\",\"code\":\"caseworkctl.operational-failure\",",
            "\"path\":\"runtime\",\"message\":\"A dependency was unavailable.\",",
            "\"suggestedAction\":\"Restore the dependency, then retry.\"}]}'\n",
            "exit 3\n",
        ),
    )
    .unwrap();
    let helper_failure = check_with_casework_tool(scratch.path(), &state, &tool);

    assert_eq!(helper_failure.status.code(), Some(3), "{helper_failure:?}");
    let report: serde_json::Value = serde_json::from_slice(&helper_failure.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/casework/path");
    assert_eq!(diagnostic["code"], "rstack.dev.check-unavailable");
    assert_eq!(
        diagnostic["source"]["file"],
        utf8(&scratch.path().join("dev.yaml")),
        "{report}"
    );
    assert!(diagnostic["source"]["line"].is_u64(), "{report}");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("caseworkctl.operational-failure"),
        "{diagnostic}"
    );
    assert!(!state.exists());

    fs::write(
        &tool,
        format!("#!/usr/bin/env bash\nset -euo pipefail\n{CASEWORK_FACTS_COMMAND}")
            + concat!(
                "printf '%s\\n' '",
                "{\"ok\":false,\"command\":\"explain\",\"status\":\"domain-refusal\",",
                "\"apiVersion\":\"id.registrystack.org/formats/casework/report/v1\",",
                "\"kind\":\"CaseworkReport\",\"version\":\"0.46.1-dev\",",
                "\"diagnostics\":[{\"severity\":\"error\",\"code\":\"casework.project.invalid\",",
                "\"path\":\"/reviewPolicies\",\"message\":\"The authored project was refused.\",",
                "\"suggestedAction\":\"Correct the Casework project.\"}]}'\n",
                "exit 1\n",
            ),
    )
    .unwrap();
    let invalid = check_with_casework_tool(scratch.path(), &state, &tool);

    assert_eq!(invalid.status.code(), Some(1), "{invalid:?}");
    let report: serde_json::Value = serde_json::from_slice(&invalid.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["path"], "/products/casework/path");
    assert_eq!(
        diagnostic["message"],
        "The owning casework tool refused this project's identity facts (casework.project.invalid)."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Run the owning product check on this project and inspect its identity-facts diagnostics."
    );
    assert!(!state.exists());
}

#[test]
fn a_malformed_plan_names_its_field_before_allocating_run_state() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fs::write(
        scratch.path().join("dev.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\nkind: RStackDev\nissuer: https://example.test\nproducts: {unrecognised: {path: registry}}\naudiences: {unrecognised: test}\npeople: {}\njourneyFile: dev-journeys.yaml\n",
    )
    .unwrap();
    // The plan lists no hosting product, so the first available host reports
    // the plan error.
    let result = start(scratch.path(), &state);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "domain");
    assert!(report.get("diagnostics").is_none());
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("/products/unrecognised"),
        "{report}"
    );
    assert!(!state.exists());
}

#[test]
fn a_run_id_cannot_name_a_path() {
    let scratch = tempfile::tempdir().unwrap();
    // Plain stop reads a non-ID as a project, so only the options that need a
    // run ID still answer with it. None of them may touch the path.
    for option in ["--clean", "--recover"] {
        let result = dev_json(scratch.path(), &["stop", "../other-run", option]);
        assert!(!result.status.success());
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("run ID"));
    }
    let result = dev_json(scratch.path(), &["stop", "../other-run"]);
    assert!(!result.status.success());
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

/// A system binary such as `true` or `false`, wherever this platform keeps it.
fn system_binary(name: &str) -> std::path::PathBuf {
    ["/usr/bin", "/bin"]
        .into_iter()
        .map(|directory| std::path::Path::new(directory).join(name))
        .find(|path| path.is_file())
        .unwrap()
}

/// A BReg test tool that supplies the real owning explanations and HTTP contract
/// before the supervisor encounters the configured worker-side check result.
fn explain_only_tool(directory: &std::path::Path, fail_check: bool) -> std::path::PathBuf {
    let path = directory.join("bregctl-explain-only");
    let command = if fail_check {
        r#"printf '%s\n' '{"ok":false,"command":"check","diagnostics":[{"code":"fixture.worker-check-refusal"}]}'; exit 3"#
    } else {
        r#"printf '%s\n' '{"ok":true,"command":"check"}'"#
    };
    write_executable(
        &path,
        format!(
            "#!/usr/bin/env bash\nset -euo pipefail\ncase \"$*\" in\n  *explain*|*generate*) exec \"$RSTACK_TEST_REAL_BREGCTL_BIN\" \"$@\" ;;\n  *check*) {command} ;;\n  *) exit 1 ;;\nesac\n"
        ),
        0o755,
    );
    path
}

/// Start a BReg run whose product tool and runtime are the given binaries and
/// whose PostgreSQL administrator URL is `database_url`. The launcher would run
/// the stand-in tool as the host, so the test runs the built host directly.
fn start_with_breg_binaries(
    root: &std::path::Path,
    state: &std::path::Path,
    (tool, runtime): (&std::path::Path, &std::path::Path),
    database_url: &str,
) -> std::process::Output {
    Command::new(host("bregctl"))
        .args(["rstack-dev", "start", "--json", "--"])
        .arg(root)
        .env("RSTACK_DEV_STATE_DIR", state)
        .env("RSTACK_DEV_DATABASE_URL", database_url)
        .env_remove("RSTACK_DEV_DATABASE_CA")
        .env("RSTACK_BREGCTL_BIN", tool)
        .env("RSTACK_TEST_REAL_BREGCTL_BIN", host("bregctl"))
        .env("RSTACK_BREG_BIN", runtime)
        .output()
        .unwrap()
}

/// The run directories `state` still holds; kept logs of failed runs are not
/// runs.
fn live_runs(state: &std::path::Path) -> Vec<String> {
    match fs::read_dir(state) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            // A `.RUN_ID.removing` directory is a stopped run whose files are
            // still being deleted.
            .filter(|name| name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("cannot read the run state: {error}"),
    }
}

#[test]
fn worker_restores_a_valid_plan_whose_captured_input_exceeds_512_kib() {
    let scratch = tempfile::tempdir().unwrap();
    let project_root = scratch.path().join("project");
    fs::create_dir(&project_root).unwrap();
    fixture_project(&project_root, "");
    let raw = BASE64.encode(vec![b'x'; 400 * 1024]);
    // The captured input carries the plan's base64 body verbatim, so it is
    // larger than the body itself.
    assert!(raw.len() > 512 * 1024, "raw body: {}", raw.len());
    let plan = serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "issuer": "https://issuer.example.invalid",
        "products": {"breg": {"projects": {"breg": {"path": "."}}}},
        "audiences": {"breg": "registry"},
        "people": {"operator": {
            "subject": "operator", "client": "operator-client",
            "roles": ["operator"]
        }},
        "journeyFile": "dev-journeys.yaml"
    });
    let journeys = serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
        "kind": "RStackJourneys",
        "journeys": [{"id": "smoke", "steps": [{
            "id": "send-raw", "product": "breg", "as": "operator", "method": "POST",
            "path": "/v1/actions/review-action",
            "raw": {"contentType": "application/octet-stream", "base64": raw},
            "expect": {"status": 415}
        }]}]
    });
    let document = serde_json::to_vec(&journeys).unwrap();
    assert!(
        document.len() <= registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES,
        "the regression fixture must remain a valid-size journeys file"
    );
    fs::write(project_root.join("dev-journeys.yaml"), &document).unwrap();
    fs::write(
        project_root.join("dev.yaml"),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();

    let checked = check(&project_root, &scratch.path().join("check-state"), true);
    assert!(
        checked.status.success(),
        "the substantial development plan was refused"
    );

    // The supervisor captures the plan for its worker; a refusing product tool
    // proves the worker restored that capture and reached the product
    // inspection.
    let state = scratch.path().join("state");
    let false_binary = system_binary("false");
    let database = RefusingPort::new();
    let result = start_with_breg_binaries(
        &project_root,
        &state,
        (&explain_only_tool(scratch.path(), true), &false_binary),
        &format!("postgresql://127.0.0.1:{}/postgres", database.port()),
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    assert_eq!(result.status.code(), Some(3), "{report}");
    let error = report["error"]["message"].as_str().unwrap();
    assert!(error.contains("fixture.worker-check-refusal"), "{error}");
    assert!(!error.contains("cannot restore the captured development plan"));
    assert_eq!(live_runs(&state), Vec::<String>::new());
}

#[test]
fn start_reports_an_unreachable_postgresql_server_as_operational() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), "");
    let canary = "rstack-dev-admin-password-canary";
    let database = RefusingPort::new();

    let result = start_with_breg_binaries(
        scratch.path(),
        &state,
        (
            &explain_only_tool(scratch.path(), false),
            &system_binary("false"),
        ),
        &format!(
            "postgresql://admin:{canary}@127.0.0.1:{}/postgres",
            database.port()
        ),
    );

    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    assert_eq!(result.status.code(), Some(3), "{report}");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot establish the PostgreSQL administrator session"),
        "{report}"
    );
    // The run released everything itself, so there is nothing to recover.
    assert!(report.get("run_id").is_none(), "{report}");
    assert!(report.get("recovery").is_none(), "{report}");
    assert_eq!(live_runs(&state), Vec::<String>::new());
    for output in [&result.stdout, &result.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(canary));
    }
}

const DEV_RUN_LABEL: &str = "org.registrystack.rstack.dev-run";

/// A state directory for the fake Docker CLI whose `port` answer names `port`
/// on loopback.
fn fake_docker_state(directory: &std::path::Path, port: u16) -> std::path::PathBuf {
    let state = directory.join("docker-state");
    fs::create_dir(&state).unwrap();
    fs::write(state.join("port-answer"), format!("127.0.0.1:{port}\n")).unwrap();
    state
}

/// Start a BReg run with no PostgreSQL administrator URL, so the run starts
/// its own server in Docker, with `path` as `PATH` and the fake Docker CLI's
/// state in `docker`, if any. The launcher would run the stand-in tool as the
/// host, so the test runs the built host directly.
fn start_managed(
    root: &std::path::Path,
    state: &std::path::Path,
    path: &std::ffi::OsStr,
    docker: Option<&std::path::Path>,
) -> std::process::Output {
    let mut command = Command::new(host("bregctl"));
    command
        .args(["rstack-dev", "start", "--json", "--"])
        .arg(root)
        .env("RSTACK_DEV_STATE_DIR", state)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .env_remove("RSTACK_DEV_DATABASE_CA")
        .env("RSTACK_BREGCTL_BIN", explain_only_tool(root, false))
        .env("RSTACK_TEST_REAL_BREGCTL_BIN", host("bregctl"))
        .env("RSTACK_BREG_BIN", system_binary("false"))
        .env("PATH", path)
        .env_remove("FAKE_DOCKER_STATE");
    if let Some(docker) = docker {
        command.env("FAKE_DOCKER_STATE", docker);
    }
    command.output().unwrap()
}

#[test]
fn start_without_database_url_runs_a_labelled_container() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), "");
    let outside = tempfile::tempdir().unwrap();
    let database = RefusingPort::new();
    let docker = fake_docker_state(outside.path(), database.port());

    let result = start_managed(scratch.path(), &state, &fake_docker_path(), Some(&docker));

    // The fake container answers no PostgreSQL connection, so the run fails
    // at the administrator session the by-address path opens.
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    assert_eq!(result.status.code(), Some(3), "{report}");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot establish the PostgreSQL administrator session"),
        "{report}"
    );
    let argv = fs::read_to_string(docker.join("argv.log")).unwrap();
    let runs: Vec<_> = argv
        .lines()
        .filter(|line| line.starts_with("run "))
        .collect();
    assert_eq!(runs.len(), 1, "{argv}");
    let run_id = runs[0]
        .split(' ')
        .find_map(|word| word.strip_prefix(&format!("{DEV_RUN_LABEL}=")))
        .unwrap();
    assert!(
        run_id.len() == 32 && run_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{argv}"
    );
    assert!(runs[0].contains(" --publish 127.0.0.1::5432 "), "{argv}");
    assert!(runs[0].contains(" --env-file "), "{argv}");
    assert!(runs[0].contains(" postgres:18.7@sha256:"), "{argv}");
    assert!(!runs[0].contains("--platform"), "{argv}");
    // The first start removed its container by label and discarded the
    // volume it created. The caller has no run ID to clean up afterward.
    assert!(
        argv.contains(&format!(
            "ps --all --quiet --no-trunc --filter label={DEV_RUN_LABEL}={run_id}"
        )),
        "{argv}"
    );
    assert_eq!(fs::read_dir(docker.join("containers")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(docker.join("volumes")).unwrap().count(), 0);
    assert!(report.get("run_id").is_none(), "{report}");
    assert_eq!(live_runs(&state), Vec::<String>::new());
    // The drawn administrator password reached Docker only in a file.
    let env_file = fs::read_to_string(docker.join("env-file")).unwrap();
    let password = env_file
        .strip_prefix("POSTGRES_PASSWORD=")
        .unwrap()
        .trim_end();
    assert!(!password.is_empty());
    assert!(!argv.contains(password));
    for output in [&result.stdout, &result.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(password));
    }
}

#[test]
fn missing_docker_names_both_ways_out() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    fixture_project(scratch.path(), "");
    // The stand-in product tool needs bash, and nothing else on PATH.
    let bash_only = tempfile::tempdir().unwrap();
    symlink(system_binary("bash"), bash_only.path().join("bash")).unwrap();

    // A Docker CLI whose daemon does not answer, then no Docker CLI at all.
    for path in [fake_docker_path(), bash_only.path().as_os_str().to_owned()] {
        let result = start_managed(scratch.path(), &state, &path, None);

        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_error_envelope(&report, "operational");
        assert_eq!(result.status.code(), Some(3), "{report}");
        let message = report["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("install Docker, or pass --database-url"),
            "{message}"
        );
        assert!(report.get("run_id").is_none(), "{report}");
        assert!(!state.exists());
    }
}

/// A project whose plan lists only Casework: the standalone decision example
/// and one journey that reads its review policies.
fn casework_only_project(root: &std::path::Path) {
    fs::create_dir_all(root.join("casework")).unwrap();
    fs::write(
        root.join("casework/casework.yaml"),
        include_str!("../../../products/casework/examples/standalone-decision/casework.yaml"),
    )
    .unwrap();
    service(
        root,
        "  staff: {actorKind: human, accessProfiles: {casework: [staff]}}\n",
    );
    fs::write(
        root.join("dev.yaml"),
        concat!(
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1\n",
            "kind: RStackDev\n",
            "issuer: https://issuer.example.invalid\n",
            "products:\n",
            "  casework: {path: casework}\n",
            "audiences:\n",
            "  casework: \"urn:example:review\"\n",
            "people:\n",
            "  staff:\n",
            "    subject: staff\n",
            "    client: staff-client\n",
            "    roles: [staff]\n",
            "journeyFile: dev-journeys.yaml\n",
        ),
    )
    .unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("dev-journeys.yaml"),
        concat!(
            "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\n",
            "kind: RStackJourneys\n",
            "journeys:\n",
            "  - id: smoke\n",
            "    steps:\n",
            "      - {id: read, product: casework, as: staff, method: GET, path: /v1/review-policies, expect: {status: 200}}\n",
        ),
    )
    .unwrap();
}

/// `rstack dev` with only the Casework tools: no BReg binary is set and none
/// is installed, so the launcher runs the built `caseworkctl` as the host.
fn casework_only_dev(state: &std::path::Path) -> Command {
    let mut command = rstack_dev(state, true);
    command
        .env_remove("RSTACK_BREGCTL_BIN")
        .env_remove("RSTACK_BREG_BIN")
        .env("RSTACK_CASEWORKCTL_BIN", host("caseworkctl"));
    command
}

#[test]
fn a_casework_only_run_is_supervised_by_its_casework_host() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    casework_only_project(&project);

    let checked = casework_only_dev(&state)
        .args(["check", utf8(&project), "--deny-warnings"])
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");

    // The supervisor opens the PostgreSQL administrator session, so a refused
    // session proves `caseworkctl rstack-dev supervisor` ran the run.
    let database = RefusingPort::new();
    let result = casework_only_dev(&state)
        .args(["start", utf8(&project)])
        .env(
            "RSTACK_DEV_DATABASE_URL",
            format!(
                "postgresql://admin:unused@127.0.0.1:{}/postgres",
                database.port()
            ),
        )
        .output()
        .unwrap();

    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_error_envelope(&report, "operational");
    assert_eq!(result.status.code(), Some(3), "{report}");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot establish the PostgreSQL administrator session"),
        "{report}"
    );
    assert_eq!(live_runs(&state), Vec::<String>::new());
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built caseworkctl and casework binaries"]
fn a_casework_only_run_starts_reports_and_stops_without_breg() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    casework_only_project(&project);
    let casework = host("casework");

    let started = with_test_database(
        casework_only_dev(&state)
            .args(["start", utf8(&project)])
            .env("RSTACK_CASEWORK_BIN", &casework),
    )
    .output()
    .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    let run_id = report["run_id"].as_str().unwrap_or_default().to_owned();
    let stop = || dev_json(&state, &["stop", &run_id]);
    if !started.status.success() {
        stop();
        panic!("{started:?}");
    }
    assert_eq!(report["status"], "ready", "{report}");
    assert_eq!(report["scenarios"][0]["result"], "passed", "{report}");

    // Run-ID actions find a host without any BReg binary.
    let status = casework_only_dev(&state)
        .args(["status", &run_id])
        .output()
        .unwrap();
    let token = casework_only_dev(&state)
        .args(["token", &run_id, "--as", "staff"])
        .output()
        .unwrap();
    let stopped = casework_only_dev(&state)
        .args(["stop", &run_id])
        .output()
        .unwrap();
    if !stopped.status.success() {
        stop();
    }

    assert!(status.status.success(), "{status:?}");
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["status"], "ready", "{status}");
    // The token report holds a credential, so only its exit status is shown.
    assert!(token.status.success(), "{:?}", token.status);
    assert!(stopped.status.success(), "{stopped:?}");
    let stopped: serde_json::Value = serde_json::from_slice(&stopped.stdout).unwrap();
    assert_eq!(stopped["status"], "stopped", "{stopped}");
    assert_eq!(live_runs(&state), Vec::<String>::new());
}

#[test]
#[ignore = "requires the managed PostgreSQL Docker image and the BReg runtime"]
fn managed_restart_adds_a_first_encrypted_field_and_keeps_records() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    copy_tree(&example_project("breg/examples/minimal"), &project);

    let command = |arguments: &[&str]| {
        let mut command = rstack_dev(&state, true);
        command
            .args(arguments)
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("RSTACK_BREG_BIN", host("breg"));
        command
    };
    let start = || command(&["start", utf8(&project)]).output().unwrap();
    let first = start();
    assert!(first.status.success(), "{first:?}");
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let first_id = first["run_id"].as_str().unwrap();
    let stopped = command(&["stop", first_id]).output().unwrap();
    assert!(stopped.status.success(), "{stopped:?}");

    // Leave the contact type and its rehearsal untouched. Add an optional
    // encrypted field on a new type.
    let registry = project.join("registry.yaml");
    let source = fs::read_to_string(&registry).unwrap();
    fs::write(
        &registry,
        source
            .replace(
                "\nactions:\n",
                concat!(
                    "\n  confidential-note:\n",
                    "    route: confidential-notes\n",
                    "    primaryDataset: directory\n",
                    "    mutationMode: mutable\n",
                    "    classification: restricted\n",
                    "    label: Confidential note\n",
                    "    fields:\n",
                    "      - {id: note, type: string, maximumLength: 120, classification: restricted, encrypted: true}\n",
                    "      - {id: jurisdiction, type: string, required: true, minimumLength: 1, maximumLength: 40, classification: internal}\n",
                    "\nactions:\n",
                ),
            )
            .replace(
                "      records:\n",
                concat!(
                    "      records:\n",
                    "        - recordType: confidential-note\n",
                    "          operations: [create, get]\n",
                    "          readableFields: [note]\n",
                    "          writableFields: [note, jurisdiction]\n",
                    "          rowBoundaries:\n",
                    "            - {field: jurisdiction, claim: jurisdiction, operator: equals}\n",
                ),
            ),
    )
    .unwrap();

    let second = start();
    let second_report: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    let mut read = None;
    let clean_id = if second.status.success() {
        let id = second_report["run_id"].as_str().unwrap();
        let token = command(&["token", id, "--as", "editor"]).output().unwrap();
        if token.status.success() {
            let token: serde_json::Value = serde_json::from_slice(&token.stdout).unwrap();
            let headers = token["credentials"][0]["header_file"].as_str().unwrap();
            let url = second_report["products"]["breg"].as_str().unwrap();
            read = Some(get_with_headers(
                &format!("{url}/v1/records/contacts"),
                headers,
            ));
        }
        id
    } else {
        first_id
    };
    let cleaned = command(&["stop", clean_id, "--clean"]).output().unwrap();
    assert!(cleaned.status.success(), "{cleaned:?}");

    assert!(second.status.success(), "{second:?}");
    assert_eq!(second_report["scenarios"][0]["result"], "skipped");
    let (status, body) = read.expect("read kept records with the new run's token");
    assert_eq!(status, 200);
    assert!(body.contains("Example contact"));
    assert!(second_report["createdKeptKeys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| {
            path.as_str()
                .is_some_and(|path| path.ends_with("/field-key"))
        }));
}

#[test]
#[ignore = "requires the managed PostgreSQL Docker image and the BReg runtime"]
fn managed_restart_says_which_tests_and_journeys_prove_the_current_project() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    copy_tree(&example_project("breg/examples/minimal"), &project);
    let command = |arguments: &[&str]| {
        let mut command = rstack_dev(&state, true);
        command
            .args(arguments)
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("RSTACK_BREG_BIN", host("breg"));
        command.output().unwrap()
    };
    let report = |output: &std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let restart = || {
        let started = command(&["start", utf8(&project)]);
        let ready = report(&started);
        if started.status.success() {
            let run = ready["run_id"].as_str().unwrap();
            assert!(command(&["stop", run]).status.success());
        }
        (started.status.code(), ready)
    };
    let tests = project.join("tests/journeys.yaml");
    let authored = fs::read_to_string(&tests).unwrap();
    // The offline check accepts this answer, so only running the tests refuses it.
    let wrong = authored.replacen(
        "fields:\n            name: Example contact",
        "fields:\n            name: Another contact",
        1,
    );
    assert_ne!(wrong, authored);
    let registry = project.join("registry.yaml");
    let original = fs::read_to_string(&registry).unwrap();

    let first = restart();
    let unchanged = restart();
    fs::write(&tests, &wrong).unwrap();
    let failed = [restart(), restart()];
    // An older version leaves neither record.
    for entry in fs::read_dir(&state).unwrap() {
        let kept = entry.unwrap().path();
        for name in ["breg-tests-passed", "journey-configurations.json"] {
            if kept.join(name).exists() {
                fs::remove_file(kept.join(name)).unwrap();
            }
        }
    }
    let older = restart();
    fs::write(&tests, format!("{authored}# Reviewed.\n")).unwrap();
    let fixed = restart();
    fs::write(
        &registry,
        original.replacen(
            "\nactions:\n",
            concat!(
                "\n  directory-note:\n",
                "    route: directory-notes\n",
                "    primaryDataset: directory\n",
                "    mutationMode: mutable\n",
                "    fields:\n",
                "      - {id: name, type: string, maximumLength: 160, classification: internal}\n",
                "\nactions:\n",
            ),
            1,
        ),
    )
    .unwrap();
    let changed = restart();
    let clean = |run: &(Option<i32>, serde_json::Value)| {
        let cleaned = command(&["stop", run.1["run_id"].as_str().unwrap(), "--clean"]);
        assert!(cleaned.status.success(), "{cleaned:?}");
    };
    clean(&changed);
    let again = restart();
    clean(&again);

    let journey = |run: &(Option<i32>, serde_json::Value)| {
        assert_eq!(run.0, Some(0), "{}", run.1);
        let journey = &run.1["scenarios"][0];
        (
            journey["result"].as_str().unwrap().to_owned(),
            journey["skipReason"].as_str().map(str::to_owned),
        )
    };
    let untested = (
        "skipped".to_owned(),
        Some("configuration-changed".to_owned()),
    );
    assert_eq!(journey(&first), ("passed".to_owned(), None));
    assert_eq!(journey(&unchanged), ("skipped".to_owned(), None));
    for failed in failed.iter().chain([&older]) {
        assert_eq!(failed.0, Some(1), "{}", failed.1);
        let message = failed.1["error"]["message"].as_str().unwrap();
        assert!(message.contains("breg test failed"), "{message}");
    }
    assert_eq!(journey(&fixed), untested, "the older state has no record");
    assert_eq!(journey(&changed), untested);
    assert_eq!(journey(&again), ("passed".to_owned(), None));
}

#[test]
#[ignore = "requires the managed PostgreSQL Docker image and the BReg runtime"]
fn managed_clean_accepts_stopped_and_expired_runs_and_blocks_a_racing_start() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    copy_tree(&example_project("breg/examples/minimal"), &project);

    let path = std::env::var_os("PATH").unwrap();
    let docker = std::env::split_paths(&path)
        .map(|directory| directory.join("docker"))
        .find(|docker| docker.is_file())
        .expect("Docker is on PATH");
    let shim = scratch.path().join("docker");
    write_executable(
        &shim,
        r#"#!/bin/sh
set -eu
if [ "$1 ${2:-}" = "volume rm" ] && [ -f "$RSTACK_TEST_CLEAN_SYNC/hold" ]; then
    touch "$RSTACK_TEST_CLEAN_SYNC/removing"
    for attempt in $(seq 1 1200); do
        [ ! -f "$RSTACK_TEST_CLEAN_SYNC/hold" ] && break
        sleep 0.1
    done
fi
exec "$RSTACK_TEST_DOCKER" "$@"
"#,
        0o700,
    );
    let path = std::env::join_paths(
        std::iter::once(scratch.path().to_path_buf()).chain(std::env::split_paths(&path)),
    )
    .unwrap();
    let command = |arguments: &[&str]| {
        let mut command = rstack_dev(&state, true);
        command
            .args(arguments)
            .env("PATH", &path)
            .env("RSTACK_TEST_DOCKER", &docker)
            .env("RSTACK_TEST_CLEAN_SYNC", scratch.path())
            .env("RSTACK_BREG_BIN", host("breg"));
        command
    };
    let output_report = |output: std::process::Output| -> serde_json::Value {
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let start = |ttl| {
        output_report(
            command(&["start", utf8(&project), "--ttl", ttl])
                .output()
                .unwrap(),
        )
    };
    let stop = |run, clean| {
        let mut args = vec!["stop", run];
        if clean {
            args.push("--clean");
        }
        output_report(command(&args).output().unwrap())
    };

    let first = start("30s");
    let run = first["run_id"].as_str().unwrap();
    assert_eq!(stop(run, false)["status"], "stopped");
    assert_eq!(stop(run, true)["cleaned"], true);

    let expired = start("1s");
    let run = expired["run_id"].as_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while state.join(run).exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!state.join(run).exists(), "the run did not expire");
    assert_eq!(stop(run, true)["cleaned"], true);

    let live = start("30s");
    let run = live["run_id"].as_str().unwrap();
    let hold = scratch.path().join("hold");
    fs::write(&hold, "").unwrap();
    let clean = command(&["stop", run, "--clean"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let removing = scratch.path().join("removing");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !removing.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    let raced = removing.exists().then(|| {
        command(&["start", utf8(&project), "--ttl", "15s"])
            .output()
            .unwrap()
    });
    fs::remove_file(hold).unwrap();
    let cleaned = output_report(clean.wait_with_output().unwrap());
    assert_eq!(cleaned["cleaned"], true);
    let raced = raced.expect("the supervisor reached volume removal before returning");
    assert_eq!(raced.status.code(), Some(1), "{raced:?}");
    let refusal: serde_json::Value = serde_json::from_slice(&raced.stdout).unwrap();
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("holds this project"),
        "{refusal}"
    );
}

/// Copies the files under `source` into `target`, keeping the layout.
fn copy_tree(source: &std::path::Path, target: &std::path::Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).unwrap();
        }
    }
}

/// A product's example project under `products/`.
fn example_project(relative: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products")
        .join(relative)
}

/// A path no binary lives at, so a run that reaches for it fails.
fn missing_binary(state: &std::path::Path) -> std::path::PathBuf {
    state.join("no-such-binary")
}

/// Sends GET to `url` with the header lines in `header_file` and returns the
/// status code and body. The header file holds a credential, so it is passed
/// by name and never printed.
fn get_with_headers(url: &str, header_file: &str) -> (u16, String) {
    let output = Command::new(system_binary("curl"))
        .args([
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--max-time",
            "20",
        ])
        .args(["--header", &format!("@{header_file}")])
        .args(["--write-out", "\n%{http_code}", url])
        .output()
        .unwrap();
    assert!(output.status.success(), "curl failed: {:?}", output.status);
    let text = String::from_utf8(output.stdout).unwrap();
    let (body, status) = text.rsplit_once('\n').unwrap();
    (status.parse().unwrap(), body.to_owned())
}

/// Starts the copied example with the products' own `rstack dev`, reads
/// `read_path` from the `product` URL the report names with `person`'s token,
/// and stops the run. `dev` builds each `rstack dev` command, so a caller
/// leaves out every host the example must not need.
fn run_example_alone(
    dev: &dyn Fn(&std::path::Path) -> Command,
    example: &str,
    product: &str,
    person: &str,
    read_path: &str,
    read_contains: &str,
) {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    copy_tree(&example_project(example), &project);

    let started = with_test_database(dev(&state).args(["start", utf8(&project)]))
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    let run_id = report["run_id"].as_str().unwrap_or_default().to_owned();
    let stop = || dev_json(&state, &["stop", &run_id]);
    if !started.status.success() {
        stop();
        panic!("{started:?}");
    }
    assert_eq!(report["status"], "ready", "{report}");
    assert_eq!(report["scenarios"][0]["result"], "passed", "{report}");
    let products = report["products"].as_object().unwrap();
    assert_eq!(products.len(), 1, "{report}");
    let url = products[product].as_str().unwrap().to_owned();

    let token = dev(&state)
        .args(["token", &run_id, "--as", person])
        .output()
        .unwrap();
    let read = if token.status.success() {
        let token: serde_json::Value = serde_json::from_slice(&token.stdout).unwrap();
        let header_file = token["credentials"][0]["header_file"].as_str().unwrap();
        get_with_headers(&format!("{url}{read_path}"), header_file)
    } else {
        (0, format!("token failed: {:?}", token.status))
    };
    let stopped = dev(&state).args(["stop", &run_id]).output().unwrap();
    if !stopped.status.success() {
        stop();
    }

    assert_eq!(read.0, 200, "{}", read.1);
    assert!(read.1.contains(read_contains), "{}", read.1);
    assert!(stopped.status.success(), "{stopped:?}");
    let stopped: serde_json::Value = serde_json::from_slice(&stopped.stdout).unwrap();
    assert_eq!(stopped["status"], "stopped", "{stopped}");
    assert_eq!(live_runs(&state), Vec::<String>::new());
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built bregctl and breg binaries"]
fn breg_alone_runs_end_to_end() {
    // No Casework binary exists, so any Casework call fails the run.
    run_example_alone(
        &|state| {
            let mut command = rstack_dev(state, true);
            command
                .env("RSTACK_BREGCTL_BIN", host("bregctl"))
                .env("RSTACK_BREG_BIN", host("breg"))
                .env("RSTACK_CASEWORKCTL_BIN", missing_binary(state))
                .env("RSTACK_CASEWORK_BIN", missing_binary(state));
            command
        },
        "breg/examples/minimal",
        "breg",
        "editor",
        "/v1/records/contacts",
        "Example contact",
    );
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires Docker, its pinned receiver image, and built BReg binaries"]
fn breg_attaches_to_an_independent_signed_hook_receiver() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    copy_tree(&example_project("breg/examples/minimal"), &project);
    let fixture = project.join("fixture");
    fs::create_dir(&fixture).unwrap();
    let key = fixture.join("event-hmac");
    use std::io::Write;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .unwrap()
        .write_all(b"synthetic attach-test signing material")
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let plan = project.join("dev.yaml");
    let mut text = fs::read_to_string(&plan).unwrap();
    text.push_str(&format!(
        "\nexternalBreg:\n  hooks:\n    contact-sink: {{origin: \"http://127.0.0.1:{port}\", path: /events, keyRef: \"secret:file/event-hmac\"}}\n"
    ));
    fs::write(plan, text).unwrap();
    let registry = project.join("registry.yaml");
    let text = fs::read_to_string(&registry).unwrap().replacen(
        "\nactions:\n",
        "\n    hooks:\n      - id: contact-created\n        phase: after\n        trigger: created\n        projection: [name, jurisdiction]\n        handler: {type: url, destinationId: contact-sink}\n\nactions:\n",
        1,
    );
    fs::write(registry, text).unwrap();
    let command = |arguments: &[&str]| {
        rstack_dev(&state, true)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("RSTACK_BREG_BIN", host("breg"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(arguments)
            .output()
            .unwrap()
    };
    let checked = command(&["check", utf8(&project)]);
    assert!(
        checked.status.success(),
        "check refused the hook attachment: {}",
        String::from_utf8_lossy(&checked.stdout)
    );

    let receiver = example_project("platform/journeys/projects/hook-receiver.py");
    let receiver_mount = format!(
        "type=bind,source={},target=/receiver.py,readonly",
        receiver.display()
    );
    let fixture_mount = format!("type=bind,source={},target=/fixture", fixture.display());
    let name = format!(
        "v051-hook-{}",
        scratch.path().file_name().unwrap().to_string_lossy()
    );
    let docker = |args: &[&str]| Command::new("docker").args(args).output().unwrap();
    let image = "mcr.microsoft.com/playwright:v1.60.0-noble@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948";
    drop(listener);
    let started = docker(&[
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "--network=host",
        "--name",
        &name,
        "--mount",
        &receiver_mount,
        "--mount",
        &fixture_mount,
        "--entrypoint",
        "python3",
        image,
        "/receiver.py",
        &port.to_string(),
        "/events",
        "contact-created",
        "/fixture/event-hmac",
        "/fixture/event.json",
    ]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let origin = format!("http://127.0.0.1:{port}");
    let ready = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--noproxy",
            "*",
            "--retry",
            "5",
            "--retry-connrefused",
            "--max-time",
            "2",
        ])
        .arg(format!("{origin}/ready"))
        .output()
        .unwrap();
    let run = ready
        .status
        .success()
        .then(|| command(&["start", utf8(&project), "--ttl", "1m"]));
    let receipt_path = fixture.join("event.json");
    let receipt = run
        .as_ref()
        .filter(|output| output.status.success())
        .and_then(|_| {
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline {
                if let Some(event) = fs::read(&receipt_path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .filter(|event| event["data"]["values"]["name"] == "Example contact")
                {
                    return Some(event);
                }
                thread::sleep(Duration::from_millis(100));
            }
            None
        });
    let report = run
        .as_ref()
        .and_then(|output| serde_json::from_slice::<serde_json::Value>(&output.stdout).ok());
    let stopped = report
        .as_ref()
        .and_then(|report| report["run_id"].as_str())
        .map(|id| command(&["stop", id, "--clean"]));
    let receiver_stopped = docker(&["stop", &name]);

    assert!(receiver_stopped.status.success(), "receiver did not stop");
    assert!(
        ready.status.success(),
        "the sibling receiver did not become ready"
    );
    let started = run.expect("start was attempted");
    assert!(
        started.status.success(),
        "start refused the hook attachment: {}",
        String::from_utf8_lossy(&started.stdout)
    );
    let run = report.expect("valid start report");
    assert!(run["bregHookSink"].is_null());
    assert_eq!(run["scenarios"][0]["result"], "passed");
    assert!(stopped.expect("BReg stopped and cleaned").status.success());
    let event = receipt.expect("signed event received");
    assert_eq!(event["type"], "contact-created");
    assert_eq!(event["data"]["values"]["name"], "Example contact");
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built caseworkctl and casework binaries"]
fn casework_alone_runs_end_to_end() {
    // No BReg binary exists, so any BReg call fails the run.
    run_example_alone(
        &|state| {
            let mut command = casework_only_dev(state);
            command
                .env("RSTACK_BREGCTL_BIN", missing_binary(state))
                .env("RSTACK_BREG_BIN", missing_binary(state))
                .env("RSTACK_CASEWORK_BIN", host("casework"));
            command
        },
        "casework/examples/standalone-decision",
        "casework",
        "staff",
        "/v1/review-policies",
        "decision",
    );
}

fn represented_policy_project(project: &std::path::Path) {
    use serde_json::json;

    let starter = example_project("documents/examples/development-starter");
    let guardian = example_project("breg/examples/guardian-for-child");
    // Stage only the projects and their journeys. Both runtime files belong to the run.
    copy_tree(&guardian.join("tests"), &project.join("registry/tests"));
    let read = |file: &std::path::Path| {
        registry_platform_yaml::Reader::new(utf8(file))
            .scan(&fs::read(file).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    let mut register = read(&guardian.join("registry.yaml"));
    register["accessProfiles"]["checker"] = json!({
        "actorKind": "service", "principalClaim": "sub",
        "requesterClients": ["check-client"], "requiredScopes": ["mandates:verify"],
        "permissions": {"mandateChecks": ["guardianship"]}
    });
    let mut documents = read(&starter.join("documents.yaml"));
    documents["documentPolicies"]["citizen-delivery"]["representation"] = json!({
        "register": "civil-register", "mandateSources": ["guardianship"],
        "representativeProfiles": ["citizen"]
    });
    let mut service = read(&starter.join("service.yaml"));
    service["products"]["breg"] = json!({"projects": {"civil-register": {"path": "registry"}}});
    service["roles"]["checker"] = json!({
        "actorKind": "service", "accessProfiles": {"breg": ["checker"]}
    });
    let mut dev = read(&starter.join("dev.yaml"));
    for actor in ["registrar", "guardian"] {
        service["roles"][actor] = json!({
            "actorKind": "human", "accessProfiles": {"breg": [actor]}
        });
        dev["people"][actor] = json!({
            "subject": format!("synthetic-{actor}"), "client": "registry-portal", "roles": [actor]
        });
    }
    dev["issuer"] = json!("run");
    dev["audiences"]["civil-register"] = json!("urn:test:register");
    dev["people"]["checker"] = json!({
        "subject": "service", "client": "check-client", "roles": ["checker"]
    });
    for (name, value) in [
        ("registry/registry.yaml", register),
        ("documents.yaml", documents),
        ("service.yaml", service),
        ("dev.yaml", dev),
    ] {
        fs::write(project.join(name), serde_norway::to_string(&value).unwrap()).unwrap();
    }
    fs::copy(
        starter.join("dev-journeys.yaml"),
        project.join("dev-journeys.yaml"),
    )
    .unwrap();
}

#[test]
fn represented_policy_service_projects_the_named_register_and_documents_for_dev() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    represented_policy_project(&project);
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(&project)
        .arg("--install-root")
        .arg(scratch.path().join("install"))
        .args([
            "service",
            "plan",
            "service.yaml",
            "--dev-config",
            "dev.yaml",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["products"][0]["id"], "civil-register");
    assert_eq!(
        report["devPlan"]["products"],
        serde_json::json!([
            {"product": "breg", "project": "registry", "audience": "urn:test:register"},
            {"product": "documents", "project": ".", "audience": "urn:example:documents"},
        ])
    );
}

fn represented_policy_run() -> serde_json::Value {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    represented_policy_project(&project);
    let command = |arguments: &[&str]| {
        rstack_dev(&state, true)
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("RSTACK_BREG_BIN", host("breg"))
            .env("RSTACK_DOCUMENTSCTL_BIN", host("documentsctl"))
            .env("RSTACK_DOCUMENTS_BIN", host("documents"))
            .args(arguments)
            .output()
            .unwrap()
    };
    let start = command(&["start", utf8(&project)]);
    assert!(
        start.status.success(),
        "dev start exited with {}",
        start.status
    );
    let report: serde_json::Value = serde_json::from_slice(&start.stdout).unwrap();
    let id = report["run_id"].as_str().unwrap();
    let root = state.join(id);
    // Capture the run files while live, then clean up before any content assertion.
    let saved = ["report.json", "input.json", "processes.json"]
        .map(|file| fs::read_to_string(root.join(file)));
    let stop = command(&["stop", id, "--clean"]);
    assert!(stop.status.success());
    let stopped: serde_json::Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert!(stopped["status"] == "stopped" && stopped["cleaned"] == true);
    assert!(live_runs(&state).is_empty());

    let stdout = std::str::from_utf8(&start.stdout).unwrap();
    for output in std::iter::once(stdout).chain(saved.iter().map(|file| file.as_deref().unwrap())) {
        for marker in [
            "callContext",
            "mandateChecks",
            "session-call-context-",
            "documents-mandate-",
            "secret:file/",
            "privateKeyRef",
            "key_file",
            "\"kty\"",
            "\"eyJ",
        ] {
            assert!(
                !output.contains(marker),
                "run output disclosed binding material"
            );
        }
    }
    assert!(report["status"] == "ready");
    report
}

#[test]
#[ignore = "requires managed PostgreSQL in Docker and built BReg and Documents tools and runtimes"]
fn a_run_with_a_represented_policy_starts_with_no_authored_runtime_file() {
    let report = represented_policy_run();
    for product in ["breg", "documents"] {
        assert!(report["products"][product].is_string());
        assert!(report["runtimeConfigs"][product].is_string());
    }
    assert!(report.get("clients").is_none());
}

#[test]
#[ignore = "requires managed PostgreSQL in Docker and built BReg and Documents tools and runtimes"]
fn a_run_without_a_preview_starts_with_a_represented_policy() {
    let report = represented_policy_run();
    assert!(report.get("application").is_none());
    assert!(report["runtimeConfigs"].get("session").is_none());
    assert!(report["scenarios"][0]["steps"][0]["status"] == 200);
}

/// `rstack dev` with only the Evidence tools: no BReg or Casework binary is
/// set and none is installed, so the launcher runs the built `evidencectl` as
/// the host. `docker_state` lets the fake Docker CLI log its calls; without it
/// the fake answers as a CLI whose daemon is not running, so any call fails.
fn evidence_only_dev(
    state: &std::path::Path,
    docker_state: Option<&std::path::Path>,
    json: bool,
) -> Command {
    let mut command = rstack_dev_with_host(state, json, &missing_binary(state));
    command
        .env_remove("RSTACK_BREGCTL_BIN")
        .env_remove("RSTACK_BREG_BIN")
        .env_remove("RSTACK_CASEWORK_BIN")
        .env("RSTACK_EVIDENCECTL_BIN", host("evidencectl"))
        .env("RSTACK_EVIDENCE_BIN", host("evidence"));
    if let Some(docker_state) = docker_state {
        command.env("FAKE_DOCKER_STATE", docker_state);
    }
    command
}

/// Product dispatch needs a selected generation even when dev uses source mode.
fn starter_generation<const N: usize>(product: &str, binaries: [&str; N]) -> tempfile::TempDir {
    use serde_json::json;

    fs::create_dir_all(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let scratch = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = scratch.path();
    let bin = root.join("bin");
    let store = registry_rstack::GenerationStore::new(root.join("install"), &bin);
    let mutation = store.lock_mutation().unwrap();
    let stage = mutation.stage_generation("starter").unwrap();
    fs::hard_link(env!("CARGO_BIN_EXE_rstack"), stage.path().join("rstack")).unwrap();

    let platform = registry_rstack::install::platform().unwrap();
    let version = env!("CARGO_PKG_VERSION");
    let release = format!("v{version}");
    let suffix = if platform == "macos-arm64" {
        ".tar.gz"
    } else {
        ""
    };
    let assets = binaries.map(|binary| {
        let directory = stage.path().join("components").join(product).join(binary);
        fs::create_dir_all(&directory).unwrap();
        fs::hard_link(host(binary), directory.join(binary)).unwrap();
        json!({
            "name": format!("{binary}-{release}-{platform}{suffix}"),
            "size": 1, "sha256": "a".repeat(64)
        })
    });
    let mut payloads = assets.clone();
    for payload in &mut payloads {
        payload["kind"] = json!("binary");
    }
    let manifest = json!({
        "schema_version": "registry-stack.release-candidate.v2",
        "repository": "registrystack/registry-stack",
        "release": {"tag": release, "version": version, "source_sha": "a".repeat(40), "release_id": "test"},
        "payloads": payloads.as_slice(),
        "components": {
            "schema_version": "registry-stack.components.v1", "release": release, "launcher": {},
            "components": {(product): {
                "entrypoint": binaries[0], "dependencies": [],
                "platforms": {(platform): {"assets": assets.as_slice(), "capabilities": {"tooling": true, "runtime": binaries.contains(&product)}}}
            }}
        }
    });
    let selection = json!({
        "schema_version": "registry-stack.install-selection.v1",
        "release": release, "platform": platform, "components": [product]
    });
    fs::write(stage.path().join("manifest.json"), manifest.to_string()).unwrap();
    fs::write(stage.path().join("selection.json"), selection.to_string()).unwrap();
    let generation = stage.publish_preverified().unwrap();
    mutation.activate(&generation).unwrap();
    drop(mutation);
    scratch
}

fn init_evidence_starter() -> tempfile::TempDir {
    let scratch = starter_generation("evidence", ["evidencectl", "evidence"]);
    let root = scratch.path();
    let init = starter_launcher(root)
        .current_dir(root)
        .args(["evidence", "init", "age-check"])
        .output()
        .unwrap();
    assert!(init.status.success(), "evidence init: {}", init.status);
    scratch
}

fn starter_launcher(root: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command
        .arg("--install-root")
        .arg(root.join("install"))
        .arg("--bin-dir")
        .arg(root.join("bin"));
    command
}

fn stop_evidence_runs(state: &std::path::Path, runs: &[String]) {
    // Attempt every stop before checking any result, even if a start failed.
    let stops: Vec<_> = runs
        .iter()
        .map(|id| {
            evidence_only_dev(state, None, true)
                .args(["stop", id])
                .output()
        })
        .collect();
    for stop in stops {
        let cleanup = stop.unwrap();
        assert!(cleanup.status.success(), "cleanup: {}", cleanup.status);
    }
}

fn assert_no_live_evidence_runs(state: &std::path::Path) {
    let remaining = live_runs(state);
    stop_evidence_runs(state, &remaining);
    assert!(remaining.is_empty(), "unexpected live Evidence run");
}

fn project_tree_digest(directory: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut hash = Sha256::new();
    for entry in entries {
        let kind = entry.file_type()?;
        hash.update(entry.file_name().as_encoded_bytes());
        hash.update([0, u8::from(kind.is_dir())]);
        if kind.is_dir() {
            hash.update(project_tree_digest(&entry.path())?);
        } else if kind.is_file() {
            hash.update(Sha256::digest(fs::read(entry.path())?));
        } else {
            return Err(std::io::Error::other("unexpected project entry"));
        }
    }
    Ok(hash.finalize().into())
}

fn source_mock_port(origin: &str) -> Option<u16> {
    origin
        .strip_prefix("http://127.0.0.1:")?
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
}

#[test]
fn evidence_starter_runs_and_stops_without_a_separate_source() {
    let scratch = init_evidence_starter();
    let root = scratch.path();
    let project = root.join("age-check");
    let state = root.join("state");

    // An absolute marker catches execution even from a private project copy.
    let marker = root.join("script-ran");
    let script = project.join("serve-source.py");
    write_executable(
        &script,
        format!(
            "#!/usr/bin/env python3\nfrom pathlib import Path\nPath({}).touch()\n",
            serde_json::to_string(&marker).unwrap()
        ),
        0o700,
    );

    let dev = |action: &str, json| {
        evidence_only_dev(&state, None, json)
            .current_dir(&project)
            .arg(action)
            .output()
            .unwrap()
    };
    let before = project_tree_digest(&project).unwrap();
    // A failed journey or ask can leave a live run. Stop before asserting.
    let stop = || {
        let running = project_tree_digest(&project);
        let stopped = dev("stop", true);
        assert_no_live_evidence_runs(&state);
        assert!(!marker.try_exists().unwrap(), "ran project serve-source.py");
        assert!(stopped.status.success(), "dev stop: {}", stopped.status);
        assert!(running.unwrap() == before, "dev start changed the project");
        assert!(
            project_tree_digest(&project).unwrap() == before,
            "dev stop changed the project"
        );
    };

    let loopback_origin = |origin: &str| source_mock_port(origin).is_some();
    let started = dev("start", true);
    let report = serde_json::from_slice::<serde_json::Value>(&started.stdout);
    let probe = report
        .as_ref()
        .ok()
        .and_then(|report| report["sourceMocks"]["synthetic-register"]["origin"].as_str())
        .filter(|origin| loopback_origin(origin))
        .map(|origin| {
            ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(60)))
                .build()
                .new_agent()
                .get(origin)
                .call()
        });
    stop();
    assert!(started.status.success(), "dev start: {}", started.status);
    let report = report.expect("dev start JSON");
    let scenario = &report["scenarios"][0];
    assert!(scenario["id"] == "adult-status-route");
    assert!(scenario["result"] == "passed");
    assert!(report["askOnStart"]["answer"] == "yes");
    assert!(
        matches!(probe, Some(Err(ureq::Error::StatusCode(401)))),
        "the source mock must return 401 without its token"
    );

    let human = dev("start", false);
    stop();
    assert!(human.status.success(), "dev start: {}", human.status);
    let text = std::str::from_utf8(&human.stdout).unwrap();
    let connection =
        "  Evidence connection synthetic-register calls the source mock in mocks/source.yaml at ";
    assert!(text
        .lines()
        .any(|line| line.strip_prefix(connection).is_some_and(loopback_origin)));
    for expected in [
        "  Asked adult-status about adult as caller: yes (purpose age-check, signature and request binding verified)",
        "  Repeat it with rstack evidence ask adult-status --subject adult --as caller",
    ] {
        assert!(text.lines().any(|line| line == expected), "missing {expected}");
    }
}

fn read_source_token(state: &std::path::Path, id: &str) -> std::io::Result<String> {
    fs::read_to_string(
        state
            .join(id)
            .join("evidence-project/.generated/secrets/synthetic-source-token"),
    )
}

fn read_source_token_and_stop(state: &std::path::Path, runs: &[String]) -> String {
    // Stop removes the run's private copy, including the actual source token.
    let token = runs.first().map(|id| read_source_token(state, id));
    stop_evidence_runs(state, runs);
    token.expect("live Evidence run").expect("source token")
}

fn assert_no_source_data(project: &std::path::Path, token: &str, output: &std::process::Output) {
    let person = |name: &str| {
        let case = project.join(format!("mocks/cases/people-{name}.json"));
        let body: serde_json::Value = serde_json::from_slice(&fs::read(case).unwrap()).unwrap();
        body["record"].clone()
    };
    let adult = person("adult");
    let minor = person("minor");
    for bytes in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(bytes).unwrap();
        for forbidden in [
            adult["birth_date"].as_str().unwrap(),
            minor["birth_date"].as_str().unwrap(),
            adult["address_canary"].as_str().unwrap(),
            "birth",
            token.trim_end(),
        ] {
            assert!(!text.contains(forbidden), "command disclosed source data");
        }
    }
}

#[test]
fn start_output_holds_no_birth_date_token_or_source_record() {
    let scratch = init_evidence_starter();
    let project = scratch.path().join("age-check");
    let state = scratch.path().join("state");

    for json in [false, true] {
        let started = evidence_only_dev(&state, None, json)
            .current_dir(&project)
            .arg("start")
            .output()
            .unwrap();
        let runs = live_runs(&state);
        let token = read_source_token_and_stop(&state, &runs);
        assert!(started.status.success(), "dev start: {}", started.status);
        assert_no_source_data(&project, &token, &started);
    }
}

fn ready_run_recovery(id: &str) -> String {
    format!(
        "  Run {id} is still running. Inspect it with rstack dev status {id}, stop it with rstack dev stop {id}, then fix the problem and run rstack dev start."
    )
}

#[test]
fn a_failed_ask_on_start_exits_1_keeps_the_run_and_prints_recovery() {
    let scratch = init_evidence_starter();
    let project = scratch.path().join("age-check");
    let state = scratch.path().join("state");
    let plan = project.join("dev.yaml");
    let text = fs::read_to_string(&plan).unwrap();
    fs::write(plan, text.replace("subject: adult", "subject: missing")).unwrap();

    let started = evidence_only_dev(&state, None, false)
        .current_dir(&project)
        .arg("start")
        .output()
        .unwrap();
    let runs = live_runs(&state);
    let status = runs.first().map(|id| {
        evidence_only_dev(&state, None, true)
            .args(["status", id])
            .output()
    });
    let asks = ["missing", "ambiguous"].map(|subject| {
        [false, true].map(|json| {
            let mut command = starter_launcher(scratch.path());
            if json {
                command.args(["--format", "json"]);
            }
            command
                .current_dir(&project)
                .env("RSTACK_DEV_STATE_DIR", &state)
                .env_remove("EVIDENCE_BIN")
                .args(["evidence", "ask", "adult-status"])
                .args(["--subject", subject, "--as", "caller"])
                .output()
        })
    });
    let token = read_source_token_and_stop(&state, &runs);
    assert_eq!(started.status.code(), Some(1));
    assert_no_source_data(&project, &token, &started);
    let status = status.expect("live Evidence run").unwrap();
    assert!(status.status.success(), "dev status: {}", status.status);
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(report["status"] == "ready");
    let recovery = ready_run_recovery(&runs[0]);
    let output = std::str::from_utf8(&started.stdout).unwrap();
    assert!(output
        .lines()
        .any(|line| line == "  Asked adult-status about missing as caller: no verified answer"));
    let message = "Evidence unavailable. This says nothing about the subject.";
    assert!(output.contains(message));
    assert!(output.lines().last() == Some(recovery.as_str()));

    let action = "Check the test subject before asking again.";
    let [missing, ambiguous] = asks.map(|pair| {
        let [human, json] = pair.map(|result| {
            let output = result.unwrap();
            assert_no_source_data(&project, &token, &output);
            assert_eq!(output.status.code(), Some(1));
            output
        });
        assert!(human.stdout.is_empty());
        assert!(human.stderr == format!("Purpose: age-check\n{message} {action}\n").as_bytes());
        assert!(json.stderr.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert!(report["ok"] == false && report["outcome"] == "not-available");
        assert!(report["purpose"] == "age-check");
        assert!(report.get("answer").is_none() && report.get("value").is_none());
        assert!(report["diagnostics"][0]["message"] == message);
        assert!(report["diagnostics"][0]["suggestedAction"] == action);
        report
    });
    assert!(missing["diagnostics"] == ambiguous["diagnostics"]);
}

#[test]
fn a_second_start_in_one_project_ends_with_the_stop_and_ask_again_line() {
    let scratch = init_evidence_starter();
    let project = scratch.path().join("age-check");
    let state = scratch.path().join("state");
    let run = |args: &[&str]| {
        starter_launcher(scratch.path())
            .current_dir(&project)
            .env("RSTACK_DEV_STATE_DIR", &state)
            .env("PATH", fake_docker_path())
            .env_remove("RSTACK_EVIDENCECTL_BIN")
            .env_remove("RSTACK_EVIDENCE_BIN")
            .env_remove("EVIDENCE_BIN")
            .args(args)
            .output()
    };

    let started = run(&["dev", "start"]);
    let original = live_runs(&state);
    let duplicate = run(&["dev", "start"]);
    let status = run(&["dev", "status", "."]);
    // Identify the second run independently of the recovery line under test.
    let mut added = live_runs(&state);
    added.retain(|id| !original.contains(id));
    let ([first], [second]) = (original.as_slice(), added.as_slice()) else {
        stop_evidence_runs(&state, &live_runs(&state));
        panic!("expected one live run from each start");
    };
    let second_token = read_source_token(&state, second);
    let stopped = run(&["dev", "stop", second]);

    let ask_and_stop = || {
        let runs = live_runs(&state);
        let token = runs.first().map(|id| read_source_token(&state, id));
        let ask = run(&[
            "evidence",
            "ask",
            "adult-status",
            "--subject",
            "adult",
            "--as",
            "caller",
        ]);
        let stop = run(&["dev", "stop"]);
        assert_no_live_evidence_runs(&state);
        assert!(stop.unwrap().status.success(), "project stop failed");
        let token = token.expect("one live run").expect("source token");
        let ask = ask.unwrap();
        assert_no_source_data(&project, &token, &ask);
        assert!(ask.status.success(), "repeat ask failed");
        assert!(ask.stdout == b"adult-status about adult: yes (purpose age-check, signature and request binding verified)\n");
        (runs, token)
    };
    let (remaining, first_token) = ask_and_stop();
    assert!(remaining == original, "the original run must survive");
    let restarted = run(&["dev", "start"]);
    let (_, restart_token) = ask_and_stop();

    let started = started.unwrap();
    let restarted = restarted.unwrap();
    assert!(started.status.success() && restarted.status.success());
    assert_no_source_data(&project, &first_token, &started);
    assert_no_source_data(&project, &restart_token, &restarted);
    assert!(stopped.unwrap().status.success(), "stop by run ID failed");
    let status = status.unwrap();
    assert!(status.status.success());
    let listing = std::str::from_utf8(&status.stdout).unwrap();
    for id in [first, second] {
        assert!(listing.contains(&format!("Run {id} ready")));
    }

    let duplicate = duplicate.unwrap();
    assert_eq!(duplicate.status.code(), Some(1));
    assert_no_source_data(&project, &first_token, &duplicate);
    assert_no_source_data(&project, &second_token.unwrap(), &duplicate);
    // The existing run notice goes to stderr. The failed ask must explain
    // the project lookup on stdout before the final run-specific recovery.
    for bytes in [&duplicate.stdout, &duplicate.stderr] {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(!text.contains("\"cause\"") && !text.contains("cause:"));
        assert!(!text.contains("Bearer "));
    }
    let text = std::str::from_utf8(&duplicate.stdout).unwrap();
    let recovery = format!(
        "  Run {second} is still running and this project has more than one live run. List them with rstack dev status . and stop each run you do not want with rstack dev stop RUN_ID. When one is left, run: rstack evidence ask adult-status --subject adult --as caller"
    );
    let (_, guidance) = text
        .strip_suffix(&format!("\n{recovery}\n"))
        .expect("last line must identify the second run")
        .split_once("  Asked adult-status about adult as caller: no verified answer\n")
        .expect("expected an unverified startup ask");
    assert!(guidance
        .lines()
        .any(|line| line == "  Journey adult-status-route passed"));
    let status_hint = guidance.contains("rstack dev status .");
    let stop_hint = guidance.contains("rstack dev stop RUN_ID");
    let missing_cause = guidance.contains("Correct the cause reported above");
    assert!(
        status_hint && stop_hint && !missing_cause,
        "duplicate start guidance: status hint={status_hint}, stop hint={stop_hint}, refers to hidden cause={missing_cause}"
    );
}

#[test]
fn two_starter_runs_get_separate_source_mock_ports() {
    let scratch = init_evidence_starter();
    let state = scratch.path().join("state");
    // Each ask resolves its run by project, so give the two copies distinct paths.
    let first = scratch.path().join("age-check");
    let second = scratch.path().join("second");
    copy_tree(&first, &second);
    // Preserve the modes Evidence checks even when the umask restricts new directories.
    for dir in ["access", "access/clients"] {
        let permissions = fs::metadata(first.join(dir)).unwrap().permissions();
        fs::set_permissions(second.join(dir), permissions).unwrap();
    }
    let starts = [first, second].map(|project| {
        evidence_only_dev(&state, None, true)
            .current_dir(project)
            .arg("start")
            .output()
    });
    let runs = live_runs(&state);
    stop_evidence_runs(&state, &runs);
    let ports = starts.map(|start| {
        let started = start.unwrap();
        assert!(started.status.success(), "dev start: {}", started.status);
        let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
        report["sourceMocks"]["synthetic-register"]["origin"]
            .as_str()
            .and_then(source_mock_port)
            .expect("source mock loopback port")
    });
    assert_eq!(runs.len(), 2);
    assert!(ports[0] != ports[1], "the runs shared a source mock port");
}

/// Own the supervisor directly so loss can be tested without signalling a
/// process found by PID. Only the guard ever signals the mock's group.
struct SourceMockRun {
    supervisor: GuardFixture,
    root: std::path::PathBuf,
    _scratch: tempfile::TempDir,
}

impl SourceMockRun {
    fn start(ttl_seconds: u64, block_package: bool) -> Self {
        use std::os::unix::fs::DirBuilderExt;

        let scratch = tempfile::tempdir().unwrap();
        let fixture = scratch.path().canonicalize().unwrap();
        let project = fixture.join("project");
        copy_tree(&example_project("evidence/examples/standalone"), &project);
        let state = fixture.join("state");
        let root = state.join(RUN_ID);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&root)
            .unwrap();
        // Packaging refuses to replace an existing candidate. The earlier
        // target creation, mock launch and Evidence check can all succeed.
        if block_package {
            fs::create_dir(root.join("evidence-candidate")).unwrap();
        }
        let input = serde_json::json!({
            "run_id": RUN_ID, "project": project, "ttl_seconds": ttl_seconds,
            "plan": {
                "issuer": "run", "journeyFile": "dev-journeys.yaml", "people": {},
                "products": [{"product": "evidence", "project": ".",
                    "audience": "urn:example:resource:standalone-evidence"}],
                "sourceMocks": {"synthetic-register": {"configFile": "mocks/source.yaml"}}
            },
            "schema_people": [], "breg_authority": null, "casework_principals": {},
            "binaries": {"evidence": {"tool": host("evidencectl"), "runtime": host("evidence")}}
        });
        fs::write(root.join("input.json"), input.to_string()).unwrap();
        fs::write(root.join("postgres-identity.json"), "null").unwrap();
        let supervisor = GuardFixture::capture(
            Command::new(host("evidencectl"))
                .args(["rstack-dev", "supervisor"])
                .arg(&root)
                .env("RSTACK_DEV_STATE_DIR", state)
                .env("REGISTRY_STACK_POSTURE", "development")
                .env_remove("RSTACK_DEV_DATABASE_URL")
                .env_remove("RSTACK_DEV_DATABASE_CA")
                .env("PATH", fake_docker_path())
                .env_remove("FAKE_DOCKER_STATE"),
        );
        Self {
            supervisor,
            root,
            _scratch: scratch,
        }
    }

    fn wait_for_file(&mut self, name: &str) -> serde_json::Value {
        let file = self.root.join(name);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !file.try_exists().unwrap() {
            assert!(
                self.supervisor.guard.try_wait().unwrap().is_none(),
                "supervisor exited before {name}"
            );
            assert!(Instant::now() < deadline, "timed out waiting for {name}");
            thread::sleep(Duration::from_millis(10));
        }
        serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
    }

    fn ready(&mut self) -> (SourceMock, u64) {
        let report = self.wait_for_file("report.json");
        assert!(report["status"] == "ready");
        let origin = &report["sourceMocks"]["synthetic-register"]["origin"];
        let mock = SourceMock::listening(self.mock_group(), origin);
        (mock, report["expires_at"].as_u64().unwrap())
    }

    fn mock_group(&mut self) -> rustix::process::Pid {
        let processes = self.wait_for_file("processes.json");
        let mock = processes
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["application"] == "source-mock-synthetic-register")
            .expect("recorded mock process");
        let raw = i32::try_from(mock["pgid"].as_u64().unwrap()).unwrap();
        let group = rustix::process::Pid::from_raw(raw).unwrap();
        rustix::process::test_kill_process_group(group).expect("live mock group");
        group
    }

    fn stop(&self, arguments: &[&str]) -> serde_json::Value {
        let mut stop = GuardFixture::capture(
            evidence_only_dev(self.root.parent().unwrap(), None, true)
                .arg("stop")
                .arg(RUN_ID)
                .args(arguments),
        );
        assert!(stop.wait_for_exit().success(), "dev stop failed");
        let report = stop.reply();
        assert!(report["status"] == "stopped");
        report
    }
}

impl GuardFixture {
    fn capture(command: &mut Command) -> Self {
        let guard = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            guard,
            workload: None,
        }
    }

    fn wait_for_exit(&mut self) -> std::process::ExitStatus {
        use std::io::Read;

        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = self.guard.try_wait().unwrap() {
                let mut stderr = self.guard.stderr.take().unwrap();
                assert_eq!(
                    stderr.read(&mut [0]).unwrap(),
                    0,
                    "unexpected development command stderr"
                );
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "development command did not exit"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn reply(&mut self) -> serde_json::Value {
        serde_json::from_reader(self.guard.stdout.take().unwrap()).unwrap()
    }
}

struct SourceMock {
    address: std::net::SocketAddr,
    group: rustix::process::Pid,
}

impl SourceMock {
    fn listening(group: rustix::process::Pid, origin: &serde_json::Value) -> Self {
        let address: std::net::SocketAddr = origin
            .as_str()
            .unwrap()
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap();
        assert!(address.ip().is_loopback() && address.port() != 0);
        let deadline = Instant::now() + Duration::from_secs(60);
        while std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err() {
            assert!(Instant::now() < deadline, "the mock never listened");
            thread::sleep(Duration::from_millis(10));
        }
        Self { address, group }
    }

    fn assert_gone(&self) {
        assert_eq!(
            rustix::process::test_kill_process_group(self.group),
            Err(rustix::io::Errno::SRCH)
        );
        assert!(
            matches!(
                std::net::TcpStream::connect_timeout(&self.address, Duration::from_secs(1)),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused
            ),
            "the mock listener was not released"
        );
    }
}

#[test]
fn the_source_mock_is_gone_after_stop() {
    let mut run = SourceMockRun::start(60, false);
    let (mock, _) = run.ready();
    run.stop(&[]);
    assert!(run.supervisor.wait_for_exit().success());
    assert!(!run.root.try_exists().unwrap());
    mock.assert_gone();
}

#[test]
fn a_failed_start_leaves_no_source_mock() {
    let mut run = SourceMockRun::start(60, true);
    // Failed starts have no ready report. Capture the rewritten target and
    // group while the supervisor still owns both.
    let group = run.mock_group();
    let bytes = fs::read(run.root.join("evidence-target/target.yaml"))
        .unwrap_or_else(|_| panic!("cannot read the run target"));
    let target = registry_platform_yaml::Reader::new("target.yaml")
        .scan(&bytes)
        .unwrap_or_else(|_| panic!("cannot parse the run target"))
        .expect("the run target is empty")
        .to_json_value();
    let origin = &target["connections"]["synthetic-register"]["endpoints"]["register"]["origin"];
    let mock = SourceMock::listening(group, origin);
    assert!(run.supervisor.wait_for_exit().success());
    let reply = run.supervisor.reply();
    assert!(reply["outcome"] == "failed");
    assert!(reply["error"]
        .as_str()
        .unwrap()
        .contains("evidence.package.output-exists"));
    assert!(!run.root.try_exists().unwrap());
    mock.assert_gone();
}

#[test]
fn an_expired_run_stops_its_source_mock() {
    let mut run = SourceMockRun::start(3, false);
    let (mock, expiry) = run.ready();
    assert!(run.supervisor.wait_for_exit().success());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert!(now.as_secs() >= expiry, "the run ended before expiry");
    assert!(!run.root.try_exists().unwrap());
    mock.assert_gone();
}

#[test]
fn recovery_releases_a_source_mock_after_supervisor_loss() {
    let mut run = SourceMockRun::start(60, false);
    let (mock, _) = run.ready();
    run.supervisor.guard.kill().unwrap();
    assert!(!run.supervisor.wait_for_exit().success());
    let report = run.stop(&["--recover"]);
    assert!(report["recovered"]["stopped_process_groups"]
        .as_array()
        .unwrap()
        .iter()
        .any(|group| *group == mock.group.as_raw_nonzero().get()));
    assert!(!run.root.try_exists().unwrap());
    mock.assert_gone();
}

fn set_register_origin(project: &std::path::Path, origin: &str) {
    let target = project.join("local-target.yaml");
    let text = fs::read_to_string(&target).unwrap();
    assert!(text.contains("http://127.0.0.1:8081"));
    fs::write(target, text.replace("http://127.0.0.1:8081", origin)).unwrap();
}

#[test]
fn a_target_pointed_elsewhere_starts_no_source() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    copy_tree(&example_project("evidence/examples/standalone"), &project);
    set_register_origin(&project, "http://register.example.invalid:8081");

    let started = evidence_only_dev(&state, None, true)
        .current_dir(&project)
        .arg("start")
        .output()
        .unwrap();
    assert_no_live_evidence_runs(&state);
    assert!(
        !state.try_exists().unwrap(),
        "dev start allocated run state"
    );
    assert_eq!(started.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert!(report["error"]["message"]
        .as_str()
        .unwrap()
        .contains("rstack.dev.source-mock-target"));
}

/// A separately served register from the test fixtures, stopped when dropped.
struct SyntheticSource {
    child: Child,
    /// Kept for the source as long as it runs.
    _port: ReservedPort,
}

fn remove_source_mocks(project: &std::path::Path) {
    let plan_path = project.join("dev.yaml");
    let mut plan = registry_platform_yaml::Reader::new("dev.yaml")
        .scan(&fs::read(&plan_path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    plan.as_object_mut().unwrap().remove("sourceMocks").unwrap();
    fs::write(plan_path, serde_norway::to_string(&plan).unwrap()).unwrap();
}

impl SyntheticSource {
    /// Initialize from an explicit starter without sourceMocks and serve its
    /// register separately, even though the starter still contains mocks/.
    fn start(project: &std::path::Path) -> Self {
        let starter = project.with_file_name("starter");
        copy_tree(&example_project("evidence/examples/standalone"), &starter);
        remove_source_mocks(&starter);
        let init = Command::new(host("evidencectl"))
            .args(["init", "--profile", "local", "--template-dir"])
            .arg(&starter)
            .arg(project)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert!(init.status.success(), "explicit starter: {}", init.status);
        let port = ReservedPort::new();
        set_register_origin(project, &port.origin());
        let child = Command::new(system_binary("python3"))
            .arg(example_project("evidence/tests/fixtures/serve-source.py"))
            .args(["--port", &port.port().to_string()])
            .current_dir(project)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let address = port.address();
        let source = Self { child, _port: port };
        let deadline = Instant::now() + Duration::from_secs(60);
        while std::net::TcpStream::connect(address).is_err() {
            assert!(
                Instant::now() < deadline,
                "the synthetic source never listened"
            );
            thread::sleep(Duration::from_millis(50));
        }
        source
    }
}

impl Drop for SyntheticSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn assert_no_session_private_key(directory: &std::path::Path, secret: &[u8]) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            assert_no_session_private_key(&entry.path(), secret);
        } else {
            let bytes = fs::read(entry.path()).unwrap();
            assert!(
                !bytes.windows(secret.len()).any(|window| window == secret),
                "Evidence received Session's private signing key"
            );
        }
    }
}

fn assert_evidence_call_context(run: &std::path::Path, config: &std::path::Path) {
    use registry_platform_config::{CallContextVerifierConfig, SecretProvidersConfig};

    let read = |file: &std::path::Path| {
        registry_platform_yaml::Reader::new(utf8(file))
            .scan(&fs::read(file).unwrap())
            .unwrap_or_else(|_| panic!("invalid Evidence configuration"))
            .expect("empty Evidence configuration")
            .to_json_value()
    };
    let candidate = config.parent().unwrap();
    let work = candidate.parent().unwrap();
    let project = work.join("evidence-project");
    let target = read(&work.join("evidence-target/target.yaml"));
    let runtime = read(config);
    // The run reserves a fresh Session origin even without a browser preview.
    let context = &runtime["authentication"]["callContext"];
    assert!(
        context == &target["authentication"]["callContext"],
        "packaging changed the run's call-context verifier"
    );
    let verifier: CallContextVerifierConfig = serde_json::from_value(context.clone())
        .unwrap_or_else(|_| panic!("invalid Evidence call-context verifier"));
    assert!(verifier.document_ref().as_str() == "secret:file/session-call-context-jwks");
    let providers: SecretProvidersConfig =
        serde_json::from_value(runtime["secretProviders"].clone())
            .unwrap_or_else(|_| panic!("invalid Evidence secret providers"));
    assert!(providers.file.as_ref().unwrap().root == project.join(".generated/secrets"));
    let jwks = providers
        .resolver(None)
        .unwrap()
        .resolve_reference(verifier.document_ref())
        .unwrap();
    assert!(
        jwks.expose_secret() == fs::read(run.join("session-call-context-jwks")).unwrap(),
        "Evidence resolved a different Session key set"
    );

    // Match the private scalar even if the JWK is reformatted or embedded in another file.
    let key: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("session-call-context-key")).unwrap()).unwrap();
    let secret = key["d"]
        .as_str()
        .expect("Session private key member")
        .as_bytes();
    for directory in [project.as_path(), candidate] {
        assert_no_session_private_key(directory, secret);
    }
}

/// Starts the standalone Evidence example alone and stops it, returning the
/// ready report after checking the state directory's remaining runs.
fn run_evidence_alone(
    scratch: &std::path::Path,
    docker_state: Option<&std::path::Path>,
) -> serde_json::Value {
    let state = scratch.join("state");
    let project = scratch.join("project");
    let _source = SyntheticSource::start(&project);

    let unix_seconds = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = unix_seconds();
    let started = evidence_only_dev(&state, docker_state, true)
        .args(["start", utf8(&project)])
        .output()
        .unwrap();
    let after = unix_seconds();
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    let run_id = report["run_id"].as_str().unwrap_or_default();
    let stop = || {
        evidence_only_dev(&state, docker_state, true)
            .args(["stop", run_id])
            .output()
            .unwrap()
    };
    if !started.status.success() {
        let stopped = stop();
        panic!(
            "Evidence start exited with {}, stop with {}",
            started.status, stopped.status
        );
    }
    // Stop removes the candidate, so inspect it live and propagate failures after cleanup.
    let checked = std::panic::catch_unwind(|| {
        // The report names the runtime configuration the run wrote, so a user can
        // hand it to `evidencectl request prepare --runtime-config`.
        let config = report["runtimeConfigs"]["evidence"].as_str().unwrap();
        assert!(
            std::path::Path::new(config).is_absolute()
                && config.ends_with("/evidence-candidate/runtime.yaml"),
            "unexpected Evidence runtime config path"
        );
        assert_evidence_call_context(&state.join(run_id), std::path::Path::new(config));
        let origin = report["products"]["evidence"]
            .as_str()
            .expect("Evidence origin");
        Command::new(system_binary("curl"))
            .args([
                "--fail",
                "--silent",
                "--show-error",
                &format!("{origin}/ready"),
            ])
            .output()
            .unwrap()
    });
    let stopped = stop();
    if !stopped.status.success() {
        let retry = stop();
        panic!(
            "Evidence stop exited with {}, retry with {}",
            stopped.status, retry.status
        );
    }
    assert_eq!(live_runs(&state), Vec::<String>::new());
    let readiness = checked.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    assert!(readiness.status.success(), "Evidence /ready request failed");
    let ready: serde_json::Value =
        serde_json::from_slice(&readiness.stdout).expect("Evidence /ready JSON");
    assert!(ready["posture"] == "development", "Evidence /ready posture");
    let expiry = report["expires_at"].as_u64().expect("run expiry");
    assert!(
        (before + 8 * 3600..=after + 8 * 3600).contains(&expiry),
        "unexpected Evidence run expiry"
    );
    report
}

#[test]
fn evidence_alone_runs_end_to_end() {
    // No BReg or Casework binary exists and no database or Docker daemon is
    // reachable, so any call to them fails the run.
    let scratch = tempfile::tempdir().unwrap();
    let report = run_evidence_alone(scratch.path(), None);

    assert!(report["status"] == "ready");
    assert!(report["scenarios"][0]["result"] == "passed");
    assert!(report.get("sourceMocks").is_none());
    let products = report["products"].as_object().unwrap();
    assert_eq!(products.len(), 1);
    assert!(products["evidence"]
        .as_str()
        .unwrap()
        .starts_with("http://127.0.0.1:"));
    assert!(report["database"]["mode"] == "none");
}

#[test]
fn evidence_only_plan_never_calls_docker() {
    let scratch = tempfile::tempdir().unwrap();
    let docker_state = scratch.path().join("docker");
    fs::create_dir(&docker_state).unwrap();
    let report = run_evidence_alone(scratch.path(), Some(&docker_state));

    assert!(report["status"] == "ready");
    let calls = fs::read_to_string(docker_state.join("argv.log")).unwrap_or_default();
    assert!(calls.is_empty(), "Evidence alone ran Docker");
}

fn snapshot_tree(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
    fn visit(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
    ) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(base).unwrap().to_path_buf();
            if entry.file_type().unwrap().is_dir() {
                out.insert(relative, None);
                visit(base, &path, out);
            } else {
                out.insert(relative, Some(fs::read(&path).unwrap()));
            }
        }
    }
    let mut entries = std::collections::BTreeMap::new();
    visit(root, root, &mut entries);
    entries
}

#[test]
fn evidence_without_local_target_refuses_check_and_start() {
    assert_missing_evidence_target(
        false,
        "/products",
        "The Evidence local target (local-target.yaml) was not found or is not a regular file.",
    );
}

#[test]
fn evidence_with_source_mocks_without_local_target_refuses_check_and_start() {
    assert_missing_evidence_target(
        true,
        "/sourceMocks",
        "The Evidence project's local-target.yaml was not found or is not a regular file.",
    );
}

fn assert_missing_evidence_target(with_mocks: bool, path: &str, message: &str) {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let docker_state = scratch.path().join("docker");
    fs::create_dir(&docker_state).unwrap();
    let project = scratch.path().join("project");
    copy_tree(&example_project("evidence/examples/standalone"), &project);
    if !with_mocks {
        remove_source_mocks(&project);
    }
    fs::remove_file(project.join("local-target.yaml")).unwrap();
    let before = snapshot_tree(&project);

    let checked = evidence_only_dev(&state, Some(&docker_state), true)
        .args(["check", utf8(&project)])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    assert!(checked.stderr.is_empty(), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["ok"], false, "{report}");
    assert_eq!(report["command"], "dev-check", "{report}");
    assert_eq!(report["status"], "domain-refusal", "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-plan", "{report}");
    assert_eq!(diagnostic["path"], path, "{report}");
    assert_eq!(diagnostic["message"], message, "{report}");
    assert!(!state.exists());
    assert_eq!(snapshot_tree(&project), before);

    let started = evidence_only_dev(&state, Some(&docker_state), true)
        .args(["start", utf8(&project)])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert_eq!(started.status.code(), Some(1), "{started:?}");
    assert!(started.stderr.is_empty(), "{started:?}");
    let start_report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_error_envelope(&start_report, "domain");
    let error = start_report["error"]["message"].as_str().unwrap();
    assert!(error.contains("rstack.dev.invalid-plan"), "{error}");
    assert!(error.contains(path), "{error}");
    assert!(error.contains(message), "{error}");
    assert!(!state.exists());
    assert_eq!(snapshot_tree(&project), before);

    let calls = fs::read_to_string(docker_state.join("argv.log")).unwrap_or_default();
    assert_eq!(calls, "", "Evidence refusal ran Docker: {calls}");
}

/// `rstack dev` with only the Notifications tools: no BReg or Casework binary is
/// set, so the launcher runs the built `notificationsctl` as the host. The fake
/// Docker CLI logs its calls in `docker_state`.
fn notifications_only_dev(state: &std::path::Path, docker_state: &std::path::Path) -> Command {
    let mut command = rstack_dev(state, true);
    command
        .env_remove("RSTACK_BREGCTL_BIN")
        .env_remove("RSTACK_BREG_BIN")
        .env_remove("RSTACK_CASEWORK_BIN")
        .env("RSTACK_NOTIFICATIONSCTL_BIN", host("notificationsctl"))
        .env("RSTACK_NOTIFICATIONS_BIN", host("notifications"))
        .env("FAKE_DOCKER_STATE", docker_state);
    command
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built notificationsctl and notifications binaries"]
fn notifications_alone_runs_end_to_end() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path().join("project");
    let docker_state = scratch.path().join("docker");
    fs::create_dir(&docker_state).unwrap();
    copy_tree(&example_project("notifications/examples/starter"), &project);

    let started = with_test_database(
        notifications_only_dev(&state, &docker_state).args(["start", utf8(&project)]),
    )
    .output()
    .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    let run_id = report["run_id"].as_str().unwrap_or_default().to_owned();
    if !started.status.success() {
        notifications_only_dev(&state, &docker_state)
            .args(["stop", &run_id])
            .output()
            .unwrap();
        panic!("{started:?}");
    }
    assert_eq!(report["status"], "ready", "{report}");
    for journey in report["scenarios"].as_array().unwrap() {
        assert_eq!(journey["result"], "passed", "{report}");
    }
    let products = report["products"].as_object().unwrap();
    assert_eq!(products.len(), 1, "{report}");
    assert!(
        report["runtimeConfigs"]["notifications"]
            .as_str()
            .unwrap()
            .ends_with("/notifications-runtime.yaml"),
        "{report}"
    );

    // The report names where each provider's sent messages can be read.
    let gateway = report["sinks"]["sms-gateway"]["url"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(report["sinks"]["sms-gateway"]["type"], "http", "{report}");
    assert_eq!(report["sinks"]["mail-relay"]["type"], "smtp", "{report}");
    let sent = Command::new(system_binary("curl"))
        .args(["--silent", "--show-error", "--noproxy", "*", &gateway])
        .output()
        .unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&sent.stdout).unwrap();
    let sent = sent["sent"].as_array().unwrap();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["provider"], "sms-gateway");
    assert_eq!(sent[0]["body"]["to"], "+15555550100");

    // The one smtp provider got a labelled Mailpit container.
    let calls = fs::read_to_string(docker_state.join("argv.log")).unwrap();
    assert!(
        calls.lines().any(|line| line.starts_with("run ")
            && line.contains("axllent/mailpit")
            && line.contains(&format!("org.registrystack.rstack.dev-run={run_id}"))),
        "{calls}"
    );

    let stopped = notifications_only_dev(&state, &docker_state)
        .args(["stop", &run_id])
        .output()
        .unwrap();
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(live_runs(&state), Vec::<String>::new());
    let left: Vec<_> = fs::read_dir(docker_state.join("containers"))
        .unwrap()
        .collect();
    assert!(left.is_empty(), "containers left behind: {left:?}");
    assert!(
        std::net::TcpStream::connect(
            gateway
                .trim_start_matches("http://")
                .trim_end_matches("/sent")
        )
        .is_err(),
        "the mock gateway still listens"
    );
}

/// Points `command` at the TLS PostgreSQL test server that
/// `RSTACK_DEV_DATABASE_URL` and `RSTACK_DEV_DATABASE_CA` name.
fn with_test_database(command: &mut Command) -> &mut Command {
    let variable = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("set {name} to a TLS PostgreSQL server"))
    };
    command
        // The runner requires a password in the URL; a trust-authenticated
        // test server ignores it.
        .env(
            "RSTACK_DEV_DATABASE_URL",
            variable("RSTACK_DEV_DATABASE_URL").replacen("postgres@", "postgres:unused@", 1),
        )
        .env("RSTACK_DEV_DATABASE_CA", variable("RSTACK_DEV_DATABASE_CA"))
}

#[test]
fn normal_check_uses_owning_casework_tool_for_exact_run_producer_chain() {
    let tool = std::env::var_os("RSTACK_TEST_CASEWORKCTL_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| host("caseworkctl"));
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    copy_tree(
        &example_project("breg/acceptance/reviewed-evidence-journey"),
        &project,
    );
    let plan_path = project.join("dev.yaml");
    let mut plan = registry_platform_yaml::Reader::new("dev.yaml")
        .scan(&fs::read(&plan_path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    plan["issuer"] = serde_json::json!("run");
    plan["application"] = serde_json::json!({"client":"browser-client","callbackPath":"/callback","healthPath":"/health","entry":"dist/main.js","prepare":"dist/prepare.js","checker":"dist/check.js","deployment":"deployment.json","configSchema":"example/host-run/v1","configEnvironment":"HOST_CONFIG","prepareVersion":"example-prepare 1.0"});
    plan["bindings"]["bregReviewAuthority"]["runIssuerBinding"] = serde_json::json!({"producer":{"expectedIssuer":"https://issuer.example.test","expectedProfile":"requester","expectedSubject":"producer"},"initiator":{"expectedIssuer":"https://issuer.example.test","trust":"run-test-people"}});
    fs::write(&plan_path, serde_norway::to_string(&plan).unwrap()).unwrap();
    fs::write(project.join("deployment.json"), "{}").unwrap();
    let original = fs::read(project.join("casework/casework.yaml")).unwrap();
    let state = scratch.path().join("state");
    let checked = check_with_casework_tool(&project, &state, &tool);
    assert!(checked.status.success(), "{checked:?}");
    assert!(!state.exists());
    // The downloaded product API path needs no application, host build or
    // browser client. It still reaches the same real source/actor validation.
    plan.as_object_mut().unwrap().remove("application");
    fs::write(&plan_path, serde_norway::to_string(&plan).unwrap()).unwrap();
    let product_only = check_with_casework_tool(&project, &state, &tool);
    assert!(product_only.status.success(), "{product_only:?}");
    assert!(!state.exists());
    let started = start_with_casework_tool(&project, &state, &tool);
    let start_report: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    // With no administrator URL the run would start its own server, and the
    // test Docker has no daemon.
    assert_eq!(started.status.code(), Some(3));
    assert!(
        start_report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--database-url"),
        "{start_report}"
    );
    assert!(!start_report.to_string().contains("--application-root"));
    assert!(!state.exists());
    let extra_root = rstack_dev(&state, true)
        .args([
            "start",
            utf8(&project),
            "--application-root",
            utf8(scratch.path()),
        ])
        .env("RSTACK_CASEWORKCTL_BIN", &tool)
        .output()
        .unwrap();
    let root_report: serde_json::Value = serde_json::from_slice(&extra_root.stdout).unwrap();
    assert_eq!(extra_root.status.code(), Some(1));
    assert!(root_report["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--application-root"));
    assert!(!state.exists());
    plan["people"]["producer"]["subject"] = serde_json::json!("mismatched-test-subject");
    fs::write(&plan_path, serde_norway::to_string(&plan).unwrap()).unwrap();
    let refused = check_with_casework_tool(&project, &state, &tool);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/bindings/bregReviewAuthority/runIssuerBinding/producer/expectedSubject"
    );
    assert!(!report.to_string().contains("mismatched-test-subject"));
    assert!(!state.exists());
    assert_eq!(
        original,
        fs::read(project.join("casework/casework.yaml")).unwrap()
    );
}

/// The reviewed-evidence acceptance project, copied beside `root` so a test
/// can edit it, and the built product binaries a full start needs. A full
/// start needs a TLS PostgreSQL server: `RSTACK_DEV_DATABASE_URL` and
/// `RSTACK_DEV_DATABASE_CA`.
struct AcceptanceRun {
    project: std::path::PathBuf,
    state: std::path::PathBuf,
    bin: std::path::PathBuf,
}

impl AcceptanceRun {
    fn new(root: &std::path::Path, expected_subject: &str) -> Self {
        fn copy(source: &std::path::Path, target: &std::path::Path) {
            fs::create_dir_all(target).unwrap();
            for entry in fs::read_dir(source).unwrap() {
                let entry = entry.unwrap();
                let destination = target.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy(&entry.path(), &destination);
                } else {
                    fs::copy(entry.path(), destination).unwrap();
                }
            }
        }
        let project = root.join("project");
        copy(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/breg/acceptance/reviewed-evidence-journey"),
            &project,
        );
        let plan_path = project.join("dev.yaml");
        let mut plan = registry_platform_yaml::Reader::new("dev.yaml")
            .scan(&fs::read(&plan_path).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value();
        let expected_issuer = plan["issuer"].as_str().unwrap().to_owned();
        plan["issuer"] = serde_json::json!("run");
        let authority = plan
            .pointer_mut("/bindings/bregReviewAuthority")
            .and_then(serde_json::Value::as_object_mut)
            .expect("the acceptance dev.yaml binds the review authority");
        authority.insert(
            "runIssuerBinding".to_owned(),
            serde_json::json!({
                "producer": {
                    "expectedIssuer": expected_issuer,
                    "expectedProfile": "requester",
                    "expectedSubject": expected_subject,
                },
                "initiator": {
                    "expectedIssuer": expected_issuer,
                    "trust": "run-test-people",
                },
            }),
        );
        fs::write(plan_path, serde_norway::to_string(&plan).unwrap()).unwrap();
        let bin = std::path::Path::new(env!("CARGO_BIN_EXE_rstack"))
            .parent()
            .unwrap()
            .to_owned();
        Self {
            project,
            state: root.join("state"),
            bin,
        }
    }

    /// A tool that records its arguments, then runs `real` unless `intercept`
    /// (a bash `case` pattern over all arguments) matches.
    fn wrapper(&self, name: &str, real: &str, intercept: &str, reply: &str) -> std::path::PathBuf {
        let path = self.state.with_file_name(format!("{name}-wrapper"));
        let log = self.state.with_file_name(format!("{name}-calls.log"));
        // The system shell strips DYLD_* variables, so the script restores the
        // library path Cargo gave this test.
        let library_path = std::env::var("DYLD_FALLBACK_LIBRARY_PATH").unwrap_or_default();
        write_executable(
            &path,
            format!(
                "#!/usr/bin/env bash\nset -uo pipefail\nexport DYLD_FALLBACK_LIBRARY_PATH='{library_path}'\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  {intercept}) {reply} ;;\n  *) exec '{}' \"$@\" ;;\nesac\n",
                log.display(),
                self.bin.join(real).display(),
            ),
            0o700,
        );
        path
    }

    fn calls(&self, name: &str) -> String {
        fs::read_to_string(self.state.with_file_name(format!("{name}-calls.log")))
            .unwrap_or_default()
    }

    fn start(
        &self,
        bregctl: &std::path::Path,
        caseworkctl: &std::path::Path,
    ) -> std::process::Output {
        with_test_database(rstack_dev(&self.state, true).args(["start", utf8(&self.project)]))
            .env("RSTACK_BREGCTL_BIN", bregctl)
            .env("RSTACK_BREG_BIN", self.bin.join("breg"))
            .env("RSTACK_CASEWORKCTL_BIN", caseworkctl)
            .env("RSTACK_CASEWORK_BIN", self.bin.join("casework"))
            .output()
            .unwrap()
    }

    /// Stop a run a test left running.
    fn stop(&self, started: &serde_json::Value) {
        if let Some(run) = started["run_id"].as_str() {
            let _ = dev_json(&self.state, &["stop", run]);
        }
    }
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built bregctl, breg, caseworkctl and casework binaries"]
fn casework_run_issuer_binding_needs_no_run_source_command() {
    let scratch = tempfile::tempdir().unwrap();
    let run = AcceptanceRun::new(scratch.path(), "producer");
    let caseworkctl = run.wrapper(
        "caseworkctl",
        "caseworkctl",
        "*\"generate run-source\"*",
        "exit 97",
    );
    let output = run.start(&run.bin.join("bregctl"), &caseworkctl);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    run.stop(&report);
    assert!(
        output.status.success(),
        "native start exited with {}: {report}",
        output.status
    );
    let calls = run.calls("caseworkctl");
    assert!(
        !calls.contains("run-source"),
        "the runner must not call generate run-source: {calls}\n{report}"
    );
    let state = run.state.canonicalize().unwrap_or(run.state);
    let mut invocations = calls.lines();
    let prepared = invocations
        .by_ref()
        .filter_map(|line| line.strip_prefix("check ")?.strip_suffix(" --format json"))
        .find(|path| {
            let path = std::path::Path::new(path);
            path.starts_with(&state) && path.ends_with("casework-bound")
        })
        .unwrap_or_else(|| panic!("the runner did not check the bound copy: {calls}\n{report}"));
    for (command, argument) in [("provider pair", "--provider-id"), ("package", "--output")] {
        let invocation = format!("{command} {prepared} {argument} ");
        assert!(
            invocations.any(|line| line.starts_with(&invocation)),
            "{command} did not reuse the prepared copy: {calls}\n{report}"
        );
    }
}

#[test]
fn refused_supervisor_startup_preserves_managed_project_state() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::DirBuilderExt;

    for (stop_at, clean, has_volume) in [
        ("casework", true, true),
        ("docker", true, true),
        ("docker", false, false),
        ("refusal", true, true),
        ("pair-copy", true, true),
        ("fixed-package", true, true),
        ("run-package", true, true),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let fixture = scratch.path().canonicalize().unwrap();
        let state = fixture.join("state");
        let root = state.join(RUN_ID);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&root)
            .unwrap();
        let project = fixture.join("project");
        fs::create_dir_all(project.join("casework")).unwrap();
        fs::write(
            project.join("casework/casework.yaml"),
            r#"
accessProfiles:
  requester: {requiredScopes: [review.write]}
trustedProducers:
  registry: {issuer: https://issuer.example.invalid, profile: requester, subject: producer}
contextProviders:
  proposal-context: {}
  retained: {description: retained-provider.json}
"#,
        )
        .unwrap();

        let fixed_issuer_pair = matches!(stop_at, "pair-copy" | "fixed-package");
        let package_refusal = matches!(stop_at, "fixed-package" | "run-package");
        if stop_at == "pair-copy" {
            let export = project.join("casework/in-tree-export.json");
            fs::write(&export, "{}\n").unwrap();
            symlink(export, project.join("casework/retained-provider.json")).unwrap();
        }

        let mut hash = Sha256::new();
        hash.update(project.as_os_str().as_encoded_bytes());
        hash.update([0]);
        hash.update(state.as_os_str().as_encoded_bytes());
        let key = hex::encode(&hash.finalize()[..16]);
        let retained = state.join(format!("development-project-{key}"));
        fs::DirBuilder::new().mode(0o700).create(&retained).unwrap();
        let marker = retained.join("generation");
        fs::write(&marker, "fixture-generation").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        let fake_docker = fixture.join("docker-state");
        fs::create_dir_all(fake_docker.join("volumes")).unwrap();
        let volume = fake_docker.join(format!("volumes/rstack-development-project-{key}"));
        let labels = format!("org.registrystack.rstack.development-project={key}\norg.registrystack.rstack.generation=fixture-generation\n");
        if has_volume {
            fs::write(&volume, &labels).unwrap();
        }

        let casework = fixture.join("caseworkctl");
        write_executable(
            &casework,
            r#"#!/usr/bin/env bash
set -euo pipefail
if [[ $# == 6 && "$1 $2 $3" == '--format json check' && "$5 $6" == '--review-package-provider proposal-context' ]]; then
	case "$STOP_AT:$4" in
		"fixed-package:$RUN_ROOT/casework-paired" | "run-package:$RUN_ROOT/casework-bound") ;;
		*) exit 2 ;;
	esac
	: >"$FIXTURE/package-started"
	printf 'package-stderr-canary\n' >&2
	printf '%s\n' '{"apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","command":"check","status":"domain-refusal","ok":false,"version":"0.53.0-dev","diagnostics":[{"severity":"error","code":"config.package.unsafe-entry","path":"/package-path-canary","message":"package-diagnostic-canary","suggestedAction":"Correct it."}]}'
	exit 1
elif [[ $# == 4 && "$1 $2 $3" == '--format json check' && "$4" == "$RUN_ROOT/casework-bound" ]]; then
	: >"$FIXTURE/casework-started"
	if [[ "$STOP_AT" == casework ]]; then
		: >"$RUN_ROOT/stop"
		sleep 60
		: >"$FIXTURE/casework-finished"
	fi
	if [[ "$STOP_AT" == refusal ]]; then
		printf 'stderr-canary\n' >&2
		printf '%s\n' '{"apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","command":"check","status":"domain-refusal","ok":false,"diagnostics":[{"severity":"error","code":"casework.review-producer.duplicate-principal","path":"/trustedProducers/other-producer","message":"diagnostic-canary","suggestedAction":"Correct it."}]}'
		exit 1
	fi
elif [[ $# != 4 || "$1 $3 $4" != 'check --format json' || "$2" != "$FIXTURE/project/casework" ]]; then
	printf 'unexpected Casework check invocation\n' >&2
	exit 2
fi
printf '%s\n' '{"apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","command":"check","status":"complete","ok":true}'
"#,
            0o700,
        );
        let docker = fixture.join("docker");
        write_executable(
            &docker,
            r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$STOP_AT" == pair-copy || "$STOP_AT" == *-package ]]; then
	printf '%s\n' "$1" >>"$FAKE_DOCKER_STATE/argv.log"
	exit 1
fi
if [[ "$1" == run ]]; then
	printf 'unexpected managed database start\n' >&2
	exit 1
fi
"$DOCKER_FIXTURE" "$@"
if [[ "$STOP_AT" == docker && "$1 ${2:-}" == 'volume ls' ]]; then
	: >"$RUN_ROOT/stop"
fi
"#,
            0o700,
        );
        let mut input = serde_json::json!({
            "run_id": RUN_ID, "project": project, "ttl_seconds": 60,
            "plan": {
                "issuer": "run", "journeyFile": "dev-journeys.yaml",
                "products": [
                    {"product": "breg", "project": ".", "audience": "registry"},
                    {"product": "casework", "project": "casework", "audience": "review"}
                ],
                "people": {"producer": {"subject": "producer", "client": "producer-client",
                    "grants": {"casework": {"profile": "requester", "scopes": ["review.write"]}}}},
                "bindings": {"bregReviewAuthority": {"id": "casework", "producer": "registry",
                    "identity": "producer", "runIssuerBinding": {"producer": {
                        "expectedIssuer": "https://issuer.example.invalid",
                        "expectedProfile": "requester", "expectedSubject": "producer"
                    }}}}
            },
            "automatic_review": true, "managed_database": true, "project_key": key, "clean": clean,
            "schema_people": [], "breg_authority": null, "casework_principals": {},
            "binaries": {
                "breg": {"tool": system_binary("true"), "runtime": system_binary("false")},
                "casework": {"tool": casework, "runtime": system_binary("false")}
            }
        });
        if fixed_issuer_pair {
            input["plan"]["issuer"] = serde_json::json!("https://issuer.example.invalid");
            input["plan"]["bindings"] = serde_json::json!({
                "caseworkContextProvider": {
                    "id": "proposal-context", "identity": "producer", "action": "review-action"
                }
            });
            input["plan"]["people"]["producer"]["grants"]["breg"] =
                serde_json::json!({"profile": "operator", "scopes": ["registry:read"]});
            input["automatic_review"] = serde_json::json!(false);
        } else if package_refusal {
            input["plan"]["bindings"]["caseworkContextProvider"] = serde_json::json!({
                "id": "proposal-context", "identity": "producer", "action": "review-action"
            });
        }
        fs::write(root.join("input.json"), input.to_string()).unwrap();

        let fake_path = fake_docker_path();
        let docker_fixture = std::env::split_paths(&fake_path)
            .next()
            .unwrap()
            .join("docker");
        let path = std::env::join_paths(
            std::iter::once(fixture.clone()).chain(std::env::split_paths(&fake_path)),
        )
        .unwrap();
        let output = Command::new(host("bregctl"))
            .args(["rstack-dev", "supervisor"])
            .arg(&root)
            .env("RSTACK_DEV_STATE_DIR", &state)
            .env("REGISTRY_STACK_POSTURE", "development")
            .env("FAKE_DOCKER_STATE", &fake_docker)
            .env("DOCKER_FIXTURE", docker_fixture)
            .env("PATH", path)
            .env("RUN_ROOT", &root)
            .env("FIXTURE", &fixture)
            .env("STOP_AT", stop_at)
            .output()
            .unwrap();

        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "failed", "{report}");
        assert_eq!(report["operational"], false, "{report}");
        if stop_at == "refusal" {
            let error = report["error"].as_str().unwrap();
            assert!(
                error.contains("/bindings/bregReviewAuthority/runIssuerBinding"),
                "{error}"
            );
            assert!(
                error.contains("same profile, issuer and subject"),
                "{error}"
            );
            assert!(!error.contains("diagnostic-canary"), "{error}");
            assert!(
                !state.join("failed").exists(),
                "the projected stderr should be discarded"
            );
        } else if stop_at == "pair-copy" {
            let error = report["error"].as_str().unwrap();
            assert!(
                error.contains("Casework project contains a symlink or non-file entry"),
                "{error}"
            );
            assert!(!error.contains("retained-provider.json"), "{error}");
        } else if package_refusal {
            let error = report["error"].as_str().unwrap();
            assert!(
                error.contains("Casework refused the prospective review package"),
                "{error}"
            );
            assert!(!error.contains("canary"), "{error}");
            assert!(
                !state.join("failed").exists(),
                "package preflight must discard stderr"
            );
        } else {
            assert_eq!(report["error"], "development run was stopped", "{report}");
        }
        assert_eq!(
            fixture.join("casework-started").exists(),
            !fixed_issuer_pair
        );
        assert_eq!(fixture.join("package-started").exists(), package_refusal);
        assert!(!fixture.join("casework-finished").exists());
        assert!(!root.exists(), "the stopped supervisor did not clean up");
        assert_eq!(fs::read_to_string(marker).unwrap(), "fixture-generation");
        if has_volume {
            assert_eq!(fs::read_to_string(volume).unwrap(), labels);
        } else {
            assert!(!volume.exists());
        }
        let calls = fake_docker.join("argv.log");
        if stop_at != "docker" {
            assert!(
                !calls.exists(),
                "Docker was called after the refused preflight"
            );
        } else {
            let calls = fs::read_to_string(calls).unwrap();
            assert!(
                calls.lines().any(|line| line.starts_with("volume ls ")),
                "{calls}"
            );
            assert!(
                !calls.lines().any(|line| line.starts_with("volume rm ")),
                "{calls}"
            );
        }
    }
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built bregctl, breg, caseworkctl and casework binaries"]
fn casework_run_issuer_mismatch_names_the_dev_yaml_pointer() {
    let scratch = tempfile::tempdir().unwrap();
    let run = AcceptanceRun::new(scratch.path(), "not-the-producer");
    let output = run.start(&run.bin.join("bregctl"), &run.bin.join("caseworkctl"));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    run.stop(&report);
    assert!(!output.status.success(), "{report}");
    assert!(
        report
            .to_string()
            .contains("/bindings/bregReviewAuthority/runIssuerBinding/producer/expectedSubject"),
        "{report}"
    );
}

#[test]
#[ignore = "requires RSTACK_DEV_DATABASE_URL, RSTACK_DEV_DATABASE_CA and built bregctl, breg, caseworkctl and casework binaries"]
fn breg_schema_test_failure_passes_the_tool_report_through() {
    let scratch = tempfile::tempdir().unwrap();
    let run = AcceptanceRun::new(scratch.path(), "producer");
    let tool_report = r#"{"ok":false,"command":"test","status":"domain-refusal","diagnostics":[{"code":"tool-owned-canary-code","message":"tool owned message","path":"/tool/owned","severity":"error","suggestedAction":"Correct it."}]}"#;
    let bregctl = run.wrapper(
        "bregctl",
        "bregctl",
        "\"test \"*",
        &format!("printf '%s\\n' '{tool_report}'; exit 1"),
    );
    let output = run.start(&bregctl, &run.bin.join("caseworkctl"));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    run.stop(&report);
    assert!(!output.status.success(), "{report}");
    fn find(root: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for entry in fs::read_dir(root).ok()? {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                if let Some(found) = find(&entry.path(), name) {
                    return Some(found);
                }
            } else if entry.file_name() == name {
                return Some(entry.path());
            }
        }
        None
    }
    let kept = find(&run.state, "breg-test-report.json")
        .unwrap_or_else(|| panic!("the failed run keeps the tool's own report: {report}"));
    let kept: serde_json::Value = serde_json::from_slice(&fs::read(kept).unwrap()).unwrap();
    assert_eq!(
        kept,
        serde_json::from_str::<serde_json::Value>(tool_report).unwrap()
    );
    assert!(
        report.to_string().contains("tool-owned-canary-code"),
        "{report}"
    );
}

#[test]
fn preview_check_is_offline_and_reports_invalid_actor_and_routes() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    let project = scratch.path();
    let dev = composed_project(project).replace("https://issuer.example.invalid", "run");
    fs::create_dir_all(project.join("functions/renew")).unwrap();
    fs::create_dir_all(project.join("web/src")).unwrap();
    fs::create_dir_all(project.join("web/public")).unwrap();
    fs::write(
        project.join("web/src/page.ts"),
        "throw Error('check executed the page')",
    )
    .unwrap();
    fs::write(project.join("web/public/index.html"), "<p>Example</p>").unwrap();
    fs::write(
        project.join("functions/renew/index.ts"),
        "throw Error('check executed the function')",
    )
    .unwrap();
    // A service with functions names its public service.
    fs::write(project.join("manifest.yaml"), "").unwrap();
    let service = project.join("service.yaml");
    let function = "{renew: {asCaller: [demo]}}";
    let restricted = "{renew: {asCaller: [demo], callers: {page: {roles: [operator]}}}}";
    // The actor holds operator. A page caller role must be human.
    let human_service = DIRECT_SERVICE.replace("actorKind: service", "actorKind: human");
    let unguarded = format!(
        "{human_service}service: {{manifest: manifest.yaml, publicService: demo}}\nui: {{project: web, output: dist}}\nfunctions: {function}\n"
    );
    fs::write(&service, &unguarded).unwrap();
    let preview = "preview:\n  actor: operator\n  page: /\n  breg: {get: [/v1/records/demo]}\n";
    fs::write(project.join("dev.yaml"), format!("{dev}{preview}")).unwrap();
    let checked = rstack_dev(&state, false)
        .args(["check", utf8(project)])
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let output = String::from_utf8(checked.stdout).unwrap();
    assert!(
        output.contains("warning[rstack.service.function-any-signed-in-person]"),
        "{output}"
    );
    let refused = check(project, &state, true);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "rstack.service.function-any-signed-in-person"
    );
    assert_eq!(diagnostic["severity"], "warning");
    assert_eq!(diagnostic["path"], "/functions/renew");
    let source = diagnostic["source"]["file"].as_str().unwrap();
    assert_eq!(
        std::path::Path::new(source),
        service.canonicalize().unwrap()
    );

    let original = unguarded.replace(function, restricted);
    fs::write(&service, &original).unwrap();
    let checked = check(project, &state, true);
    assert!(checked.status.success(), "{checked:?}");
    assert!(checked.stderr.is_empty(), "{checked:?}");
    assert!(!state.exists());
    assert!(!project.join("web/dist").exists());

    // The role reader runs before the compiler and must also accept the store.
    let stored = original.replace(
        restricted,
        "{renew: {asCaller: [demo], callers: {page: {roles: [operator]}}, store: [leases]}}",
    );
    fs::write(
        &service,
        format!("{stored}store: {{collections: [leases]}}\n"),
    )
    .unwrap();
    let checked = check(project, &state, true);
    assert!(checked.status.success(), "{checked:?}");
    assert!(!state.exists());

    fs::write(project.join("session.yaml"), "").unwrap();
    fs::write(&service, format!("{original}session: session.yaml\n")).unwrap();
    let refused = check(project, &state, true);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-plan");
    assert_eq!(diagnostic["path"], "/preview");
    assert_eq!(
        diagnostic["message"],
        "Checked Session routes need a public page, public function or external sign-in in local browser previews."
    );
    assert_eq!(
        diagnostic["suggestedAction"],
        "Declare a public page, public function or external sign-in, or use a preview service without Session."
    );
    assert!(!state.exists());

    // Put the inventory in dev.yaml while keeping the service's function valid.
    let products = "products:\n  breg:\n    projects:\n      demo: {path: .}\n";
    assert!(original.contains(products), "{original}");
    fs::write(
        &service,
        original.replace(products, "").replace(
            restricted,
            "{renew: {callers: {page: {roles: [operator]}}}}",
        ),
    )
    .unwrap();
    fs::write(
        project.join("dev.yaml"),
        format!(
            "{}{preview}",
            dev.replace(
                "audiences: {demo: registry}\n",
                &format!("{products}audiences: {{demo: registry}}\n"),
            )
        ),
    )
    .unwrap();
    let refused = check(project, &state, true);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let [diagnostic] = report["diagnostics"].as_array().unwrap().as_slice() else {
        panic!("Expected only the preview product inventory refusal: {report}");
    };
    assert_eq!(diagnostic["code"], "rstack.dev.invalid-plan", "{report}");
    assert_eq!(diagnostic["path"], "/products", "{report}");
    assert_eq!(
        diagnostic["source"]["file"],
        utf8(&project.join("dev.yaml")),
        "{report}"
    );
    assert_eq!(
        diagnostic["message"],
        "A browser preview takes its products from the sibling service.yaml."
    );
    assert!(!state.exists());
    fs::write(project.join("dev.yaml"), format!("{dev}{preview}")).unwrap();
    fs::write(&service, &unguarded).unwrap();

    let started = dev_json(&state, &["start", utf8(project)]);
    assert!(!started.status.success(), "{started:?}");
    let warnings = String::from_utf8(started.stderr).unwrap();
    assert!(
        warnings.lines().any(|line| {
            line.starts_with("warning[rstack.service.function-any-signed-in-person]")
                && line.contains("service.yaml:")
                && line.ends_with(" /functions/renew")
        }),
        "{warnings}"
    );
    let failed: serde_json::Value = serde_json::from_slice(&started.stdout).unwrap();
    assert!(
        failed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("@registrystack/client"),
        "{failed}"
    );
    assert!(!state.exists());

    fs::write(&service, &original).unwrap();
    for (from, to, pointer) in [
        ("actor: operator", "actor: missing", "/preview/actor"),
        ("page: /", "page: /api/preview.html", "/preview/page"),
        (
            "/v1/records/demo",
            "/v1/records/../demo",
            "/preview/breg/get",
        ),
        (
            "breg: {get: [/v1/records/demo]}\n",
            "breg: {get: [/v1/records/demo]}\n  functions: [renew]\n",
            "/preview/functions",
        ),
    ] {
        fs::write(
            project.join("dev.yaml"),
            format!("{dev}{}", preview.replace(from, to)),
        )
        .unwrap();
        let checked = check(project, &state, true);
        assert_eq!(checked.status.code(), Some(1), "{checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["path"], pointer, "{report}");
        assert!(!state.exists());
    }

    // service.yaml declares who may call each function and its secrets. A
    // function the preview cannot serve is refused there, and a declared
    // secret without a development value in dev.yaml.
    fs::write(project.join("dev.yaml"), format!("{dev}{preview}")).unwrap();
    for (declaration, file, pointer, message) in [
        (
            "{renew: {callers: {webhook: {scheme: standard-webhooks, secret: renew-webhook}}}}",
            "service.yaml",
            "/functions/renew/callers/webhook",
            "callers.webhook.delivery is missing.",
        ),
        (
            "{renew: {secrets: [smskey]}}",
            "dev.yaml",
            "/preview",
            "Function renew declares secret smskey, which has no development value.",
        ),
    ] {
        fs::write(&service, original.replace(restricted, declaration)).unwrap();
        let checked = check(project, &state, true);
        assert_eq!(checked.status.code(), Some(1), "{checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["path"], pointer, "{report}");
        assert_eq!(diagnostic["message"], message, "{report}");
        assert_eq!(
            diagnostic["source"]["file"],
            utf8(&project.join(file)),
            "{report}"
        );
        assert!(!state.exists());
    }

    let connected = original.replace(
        restricted,
        "{renew: {asCaller: [demo], callers: {page: {roles: [operator]}}, connections: [ledger, mainframe]}}",
    );
    fs::write(
        &service,
        format!(
            "{connected}connections:\n  ledger: {{kind: postgres}}\n  mainframe: {{kind: tcp}}\n"
        ),
    )
    .unwrap();
    let refused = check(project, &state, true);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["path"] == "/connections/mainframe"
                    && item["source"]["file"] == utf8(&project.join("dev.yaml"))
                    && item["message"] == "TCP connection mainframe has no development mapping."
                    && item["suggestedAction"]
                        .as_str()
                        .unwrap()
                        .contains("connections.mainframe")
            }),
        "{report}"
    );
    fs::write(
        project.join("dev.yaml"),
        format!("{dev}{preview}connections:\n  mainframe: {{host: localhost, port: 3270}}\n",),
    )
    .unwrap();
    let checked = check(project, &state, true);
    assert!(checked.status.success(), "{checked:?}");
    assert!(!state.exists());
}

/// The reviewed evidence project with a second reviewed Action, decided by
/// other staff of the same Casework project through the same authority. Each
/// Action has its own reader, status identity, policy and provider.
fn two_reviewed_actions(project: &std::path::Path) {
    copy_tree(
        &example_project("breg/acceptance/reviewed-evidence-journey"),
        project,
    );
    let read = |file: &str| {
        registry_platform_yaml::Reader::new(file)
            .scan(&fs::read(project.join(file)).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    let write = |file: &str, value: &serde_json::Value| {
        fs::write(project.join(file), serde_norway::to_string(value).unwrap()).unwrap();
    };
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();

    let mut registry = read("registry/registry.yaml");
    let mut action = registry["actions"]["correct-status"].clone();
    let proposal = &mut action["execution"]["proposal"];
    let members = proposal.as_object_mut().unwrap();
    members.remove("additions");
    members.remove("hooks");
    proposal["review"]["policy"]["id"] = "label-review".into();
    proposal["reviewContext"] = json(
        r#"{"id": "label-context", "fields": {
            "subjectId": {"type": "input", "input": "record"},
            "proposedLabel": {"type": "input", "input": "label"}}}"#,
    );
    action["inputs"][1] = json(
        r#"{"id": "label", "type": "string", "maximumLength": 100, "required": true,
            "classification": "internal"}"#,
    );
    action["plan"]["effects"][0]["id"] = "label".into();
    action["plan"]["effects"][0]["set"] = json(r#"{"label": {"fromInput": "label"}}"#);
    registry["actions"]["correct-label"] = action;
    let profiles = registry["accessProfiles"].as_object_mut().unwrap();
    let mut start = profiles["operator"]["permissions"]["actions"][0].clone();
    start["action"] = "correct-label".into();
    let operator = &mut profiles["operator"]["permissions"];
    operator["actions"].as_array_mut().unwrap().push(start);
    operator["proposals"].as_array_mut().unwrap().push(json(
        r#"{"action": "correct-label", "operations": ["get", "submit", "list"], "party": "owner",
            "readableInputs": ["record", "label"],
            "targets": [{"recordType": "record", "rowBoundaries": "unrestricted"}]}"#,
    ));
    let mut reviewer = profiles["reviewer"].clone();
    reviewer["requiredScopes"] = json(r#"["registry:label-review"]"#);
    reviewer["requesterClients"] = json(r#"["label-staff"]"#);
    reviewer["permissions"]["records"][0]["readableFields"] = json(r#"["label"]"#);
    let reading = &mut reviewer["permissions"]["proposals"][0];
    reading["action"] = "correct-label".into();
    reading["readableContextFields"] = json(r#"["subjectId", "proposedLabel"]"#);
    profiles.insert("label-reviewer".into(), reviewer);
    let mut status = profiles["review-status"].clone();
    status["requiredScopes"] = json(r#"["registry:label-review-status"]"#);
    status["requesterClients"] = json(r#"["label-status"]"#);
    status["permissions"]["proposals"][0]["action"] = "correct-label".into();
    profiles.insert("label-review-status".into(), status);
    write("registry/registry.yaml", &registry);

    let exports = tempfile::tempdir().unwrap();
    let output = Command::new(host("bregctl"))
        .args(["--format", "json", "generate", "schemas"])
        .arg(project.join("registry"))
        .arg("--output")
        .arg(exports.path().join("out"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let schemas = exports.path().join("out/generated/review-context-schemas");
    let index: serde_json::Value =
        serde_json::from_slice(&fs::read(schemas.join("index.json")).unwrap()).unwrap();
    fs::copy(
        schemas.join("correct-label.schema.json"),
        project.join("casework/schemas/label.schema.json"),
    )
    .unwrap();

    let mut casework = read("casework/casework.yaml");
    let mut staff = casework["accessProfiles"]["staff"].clone();
    staff["requiredScopes"] = json(r#"["casework:label-staff"]"#);
    casework["accessProfiles"]["label-staff"] = staff;
    casework["queues"]["label-reviews"] = json(r#"{"label": "Synthetic label corrections"}"#);
    let mut provider = casework["contextProviders"]["registry"].clone();
    provider["deploymentRef"] = "label-slot".into();
    provider["serviceProfiles"]["service-status"] = "label-review-status".into();
    casework["contextProviders"]["labels"] = provider;
    let mut policy = casework["reviewPolicies"]["status-review"].clone();
    let export = &index["correct-label"];
    policy["context"]["provider"] = "labels".into();
    policy["context"]["contract"] = serde_json::json!({
        "id": export["id"], "revision": export["revision"], "schemaDigest": export["digest"],
    });
    policy["stages"][0]["queue"] = "label-reviews".into();
    policy["stages"][0]["decidingProfiles"] = json(r#"["label-staff"]"#);
    policy["displaySchema"]["$ref"] = "schemas/label.schema.json".into();
    casework["reviewPolicies"]["label-review"] = policy;
    casework["trustedProducers"]["registry"]["reviewPolicies"]
        .as_array_mut()
        .unwrap()
        .push("label-review".into());
    write("casework/casework.yaml", &casework);

    let mut service = read("service.yaml");
    let mut dev = read("dev.yaml");
    service["products"] = dev.as_object_mut().unwrap().remove("products").unwrap();
    for (role, like, profiles) in [
        (
            "label-reviewer",
            "reviewer",
            r#"{"breg": ["label-reviewer"], "casework": ["label-staff"]}"#,
        ),
        (
            "label-review-status",
            "review-status",
            r#"{"breg": ["label-review-status"]}"#,
        ),
    ] {
        let mut declared = service["roles"][like].clone();
        declared["accessProfiles"] = json(profiles);
        service["roles"][role] = declared;
    }
    write("service.yaml", &service);
    dev["bindings"] = json(
        r#"{"bregReviewAuthorities": {"casework": {"producer": "registry", "identity": "producer"}},
            "caseworkContextProviders": {"registry": {"identity": "context-status"},
                "labels": {"identity": "label-status"}}}"#,
    );
    for (person, role) in [
        ("label-staff", "label-reviewer"),
        ("label-status", "label-review-status"),
    ] {
        dev["people"][person] = serde_json::json!({
            "subject": person, "client": person, "roles": [role],
            "purposes": {"breg": "registry-operations"},
        });
    }
    write("dev.yaml", &dev);
}

/// Let both reviewers sign in to a page of the service. The preview reads
/// every Action's context with one BReg profile, and Casework alone decides
/// whose case it is.
fn preview_reviewers(project: &std::path::Path, client_package: &std::path::Path) {
    for (directory, file, text) in [
        (
            "",
            "manifest.yaml",
            "public_services:\n  - id: review-corrections\n    title: Review corrections\n",
        ),
        ("web/src", "page.ts", "export {};\n"),
        (
            "web/public",
            "index.html",
            "<!doctype html><title>Review corrections</title><script type=\"module\" src=\"app.js\"></script>\n",
        ),
        (
            "",
            "package.json",
            r#"{"name": "review-corrections", "private": true, "type": "module"}"#,
        ),
    ] {
        fs::create_dir_all(project.join(directory)).unwrap();
        fs::write(project.join(directory).join(file), text).unwrap();
    }
    let modules = client_package.ancestors().nth(2).unwrap();
    copy_tree(modules, &project.join("node_modules"));

    let service = project.join("service.yaml");
    set_value(
        &service,
        "/service",
        serde_json::json!({"manifest": "manifest.yaml", "publicService": "review-corrections"}),
    );
    set_value(
        &service,
        "/ui",
        serde_json::json!({"project": "web", "output": "dist"}),
    );
    set_value(
        &service,
        "/roles/label-reviewer/accessProfiles/breg",
        serde_json::json!(["reviewer"]),
    );
    let registry = project.join("registry/registry.yaml");
    set_value(
        &registry,
        "/accessProfiles/label-reviewer",
        serde_json::Value::Null,
    );
    let target = serde_json::json!([{"recordType": "record", "rowBoundaries": "unrestricted"}]);
    set_value(
        &registry,
        "/accessProfiles/reviewer/permissions/proposals",
        serde_json::json!([
            {"action": "correct-status", "operations": ["get-review-context"], "targets": target,
                "readableContextFields": ["subjectId", "currentStatus", "proposedStatus"]},
            {"action": "correct-label", "operations": ["get-review-context"], "targets": target,
                "readableContextFields": ["subjectId", "proposedLabel"]},
        ]),
    );
    set_value(
        &registry,
        "/accessProfiles/reviewer/requesterClients",
        serde_json::json!(["staff", "label-staff"]),
    );
    let dev = project.join("dev.yaml");
    set_value(&dev, "/issuer", "run".into());
    set_value(
        &dev,
        "/bindings/bregReviewAuthorities/casework/runIssuerBinding",
        serde_json::json!({
            "producer": {"expectedIssuer": "https://issuer.example.test",
                "expectedProfile": "requester", "expectedSubject": "producer"},
            "initiator": {"expectedIssuer": "https://issuer.example.test", "trust": "run-test-people"},
        }),
    );
    let routes = serde_json::json!({"casework": {
        "get": ["/v1/review-tasks", "/v1/review-tasks/{taskId}", "/v1/review-tasks/{taskId}/context"],
        "post": ["/v1/review-tasks/{taskId}/claim", "/v1/review-tasks/{taskId}/decisions"],
    }});
    set_value(
        &dev,
        "/preview",
        serde_json::json!({"page": "/", "actors": {"reviewer": routes, "label-staff": routes}}),
    );
}

/// Replace one YAML value of a project file.
fn set_value(file: &std::path::Path, pointer: &str, value: serde_json::Value) {
    let mut document = registry_platform_yaml::Reader::new(utf8(file))
        .scan(&fs::read(file).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    let (parent, member) = pointer.rsplit_once('/').unwrap();
    let parent = document.pointer_mut(parent).unwrap();
    if value.is_null() {
        parent.as_object_mut().unwrap().remove(member).unwrap();
    } else {
        parent[member] = value;
    }
    fs::write(file, serde_norway::to_string(&document).unwrap()).unwrap();
}

#[test]
fn dev_check_binds_each_review_pair_to_an_identity_of_its_own() {
    let scratch = tempfile::tempdir().unwrap();
    let pristine = scratch.path().join("pristine");
    let state = scratch.path().join("state");
    two_reviewed_actions(&pristine);
    let check =
        |project: &std::path::Path| check_with_casework_tool(project, &state, &host("caseworkctl"));
    let accepted = check(&pristine);
    assert!(accepted.status.success(), "{accepted:?}");
    assert!(accepted.stderr.is_empty(), "{accepted:?}");

    let labels = "/bindings/caseworkContextProviders/labels";
    let authority = "/bindings/bregReviewAuthorities/casework";
    let cases = [
        // A pair without a binding would leave its reviews unanswered.
        (
            labels.to_owned(),
            serde_json::Value::Null,
            "rstack.service.review-binding",
            "/bindings/caseworkContextProviders".to_owned(),
        ),
        // An entry must name a pair of the service.
        (
            "/bindings/caseworkContextProviders/other".into(),
            serde_json::json!({"identity": "label-status"}),
            "rstack.service.review-binding",
            "/bindings/caseworkContextProviders/other".into(),
        ),
        (
            "/bindings/bregReviewAuthorities/other".into(),
            serde_json::json!({"producer": "registry", "identity": "producer"}),
            "rstack.service.review-binding",
            "/bindings/bregReviewAuthorities/other".into(),
        ),
        // The Action of a pair is never a choice of the development file.
        (
            format!("{labels}/action"),
            "correct-status".into(),
            "rstack.service.review-binding",
            format!("{labels}/action"),
        ),
        (
            format!("{authority}/producer"),
            "untrusted".into(),
            "rstack.service.review-binding",
            format!("{authority}/producer"),
        ),
        // One identity never serves two pairs or both directions.
        (
            format!("{labels}/identity"),
            "context-status".into(),
            "rstack.dev.invalid-plan",
            "/bindings/caseworkContextProviders/labels/identity".into(),
        ),
        (
            "/people/label-status/client".into(),
            "context-status".into(),
            "rstack.dev.invalid-role-assignment",
            "/people/label-status/roles".into(),
        ),
        (
            "/people/label-status/subject".into(),
            "context-status".into(),
            "rstack.dev.invalid-plan",
            "/bindings/caseworkContextProviders/labels/identity".into(),
        ),
        (
            "/people/label-status/roles".into(),
            serde_json::json!(["label-review-status", "requester"]),
            "rstack.dev.invalid-plan",
            "/bindings/caseworkContextProviders/labels/identity".into(),
        ),
        // The status identity of the other pair cannot stand in for this one.
        (
            "/people/label-status/roles".into(),
            serde_json::json!(["review-status"]),
            "rstack.dev.invalid-role-assignment",
            "/people/label-status/roles".into(),
        ),
        (
            "/bindings/caseworkContextProviders".into(),
            serde_json::json!({
                "labels": {"identity": "context-status"},
                "registry": {"identity": "label-status"},
            }),
            "rstack.dev.invalid-plan",
            "/people/context-status/roles".into(),
        ),
    ];
    for (index, (pointer, value, code, path)) in cases.into_iter().enumerate() {
        let project = scratch.path().join(format!("case-{index}"));
        copy_tree(&pristine, &project);
        set_value(&project.join("dev.yaml"), &pointer, value);
        let refused = check(&project);
        assert_eq!(refused.status.code(), Some(1), "{pointer}: {refused:?}");
        let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"], code,
            "{pointer}: {report}"
        );
        assert_eq!(
            report["diagnostics"][0]["path"],
            path.as_str(),
            "{pointer}: {report}"
        );
    }

    // One status profile for both Actions would let either credential read
    // the reviews of both.
    let project = scratch.path().join("one-status-profile");
    copy_tree(&pristine, &project);
    let registry = project.join("registry/registry.yaml");
    let proposals = "/accessProfiles/label-review-status/permissions/proposals";
    set_value(
        &registry,
        proposals,
        serde_json::json!([
            {"action": "correct-label", "operations": ["get-review-status"], "reviewAuthority": "casework"},
            {"action": "correct-status", "operations": ["get-review-status"], "reviewAuthority": "casework"},
        ]),
    );
    let refused = check(&project);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/people/label-status/roles"
    );
    assert!(
        report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("also reads the review status of another paired Action"),
        "{report}"
    );

    // BReg admits a caller to a profile by its scopes and its clients, so
    // separate profiles that ask for the same scopes keep nothing apart.
    let project = scratch.path().join("one-status-scope");
    copy_tree(&pristine, &project);
    let registry = project.join("registry/registry.yaml");
    let profile = "/accessProfiles/label-review-status";
    set_value(
        &registry,
        &format!("{profile}/requiredScopes"),
        serde_json::json!(["registry:review-status"]),
    );
    let accepted = check(&project);
    assert!(accepted.status.success(), "{accepted:?}");
    set_value(
        &registry,
        &format!("{profile}/requesterClients"),
        serde_json::Value::Null,
    );
    let refused = check(&project);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/people/context-status/roles"
    );
    assert!(
        report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("can also use the status profile of another paired Action"),
        "{report}"
    );
    assert!(!state.exists());
}

#[test]
fn dev_check_names_a_reviewed_action_that_no_office_of_the_service_decides() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    two_reviewed_actions(&project);
    let set = |file: &str, pointer: &str, value| set_value(&project.join(file), pointer, value);
    let registry = "registry/registry.yaml";
    let casework = "casework/casework.yaml";
    let null = || serde_json::Value::Null;
    set(
        registry,
        "/reviewAuthorities/other-office",
        serde_json::json!({"protocol": "id.registrystack.org/protocols/review/v1"}),
    );
    set(
        registry,
        "/actions/correct-label/execution/proposal/review/authority",
        "other-office".into(),
    );
    set(
        registry,
        "/accessProfiles/label-review-status/permissions/proposals",
        serde_json::json!([{"action": "correct-label", "operations": ["get-review-status"],
            "reviewAuthority": "other-office"}]),
    );
    set(casework, "/reviewPolicies/label-review", null());
    set(casework, "/contextProviders/labels", null());
    set(
        casework,
        "/trustedProducers/registry/reviewPolicies",
        serde_json::json!(["status-review"]),
    );
    set(
        "dev.yaml",
        "/bindings/caseworkContextProviders/labels",
        null(),
    );
    let found = || {
        let checked = rstack_dev(&state, true)
            .args(["check", utf8(&project), "--deny-warnings"])
            .env("RSTACK_CASEWORKCTL_BIN", host("caseworkctl"))
            .output()
            .unwrap();
        assert!(checked.status.success(), "{checked:?}");
        let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["code"] == "rstack.service.review-policy-elsewhere")
            .map(|item| {
                assert_eq!(item["advisory"], true, "{report}");
                item["message"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>()
    };
    let messages = found();
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert!(
        messages[0].contains("label-review") && messages[0].contains("correct-label"),
        "{messages:?}"
    );

    without_casework(&project);
    let messages = found();
    assert_eq!(messages.len(), 2, "{messages:?}");
    for policy in ["label-review", "status-review"] {
        assert!(
            messages.iter().any(|message| message.contains(policy)),
            "{messages:?}"
        );
    }
}

/// Leave only the register in a service, with the people who use it.
fn without_casework(project: &std::path::Path) {
    let service = project.join("service.yaml");
    let dev = project.join("dev.yaml");
    let read = |file: &std::path::Path| {
        registry_platform_yaml::Reader::new(utf8(file))
            .scan(&fs::read(file).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    set_value(&service, "/products/casework", serde_json::Value::Null);
    let mut roles = read(&service)["roles"].clone();
    roles.as_object_mut().unwrap().retain(|_, role| {
        let profiles = role["accessProfiles"].as_object_mut().unwrap();
        profiles.remove("casework");
        !profiles.is_empty()
    });
    let mut settings = read(&dev);
    settings["people"]
        .as_object_mut()
        .unwrap()
        .retain(|_, person| {
            person.as_object_mut().unwrap().remove("tokenFixtures");
            let held = person["roles"].as_array_mut().unwrap();
            held.retain(|role| roles.get(role.as_str().unwrap()).is_some());
            !held.is_empty()
        });
    set_value(&service, "/roles", roles);
    set_value(&dev, "/people", settings["people"].take());
    set_value(&dev, "/audiences/casework", serde_json::Value::Null);
    set_value(&dev, "/bindings", serde_json::Value::Null);
    let journeys = project.join("dev-journeys.yaml");
    let create_record = read(&journeys)["journeys"][0]["steps"][1].clone();
    set_value(
        &journeys,
        "/journeys",
        serde_json::json!([{"id": "record", "steps": [create_record]}]),
    );
}

#[test]
#[ignore = "requires Docker, Node.js 24, built BReg, Casework and Session binaries and an npm-installed local package (RSTACK_TEST_CLIENT_PACKAGE)"]
fn two_reviewed_actions_keep_each_reviewer_to_their_own_cases() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    two_reviewed_actions(&project);
    let package = std::env::var_os("RSTACK_TEST_CLIENT_PACKAGE")
        .expect("set the installed @registrystack/client package path");
    preview_reviewers(&project, std::path::Path::new(&package));
    fs::write(
        project.join("dev-journeys.yaml"),
        serde_norway::to_string(&two_office_desks_journey()).unwrap(),
    )
    .unwrap();
    let started = managed_dev_run(&state)
        .args(["start", utf8(&project)])
        .output()
        .unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&started.stdout).unwrap_or_else(|_| panic!("{started:?}"));
    let run = report["run_id"].as_str().map(str::to_owned);
    if let Some(run) = &run {
        let stopped = managed_dev_run(&state)
            .args(["stop", run, "--clean"])
            .output()
            .unwrap();
        assert!(stopped.status.success(), "{stopped:?}");
    }
    assert!(started.status.success(), "{report:#}");
    assert_eq!(report["status"], "ready", "{report:#}");
}

/// Both Actions are submitted, each reviewer reads and decides their own
/// case, and is refused the other one on every path.
fn two_office_desks_journey() -> serde_json::Value {
    let step = |id: String,
                product: &str,
                person: &str,
                method: &str,
                path: String,
                more: serde_json::Value| {
        let mut step = serde_json::json!({
            "id": id, "product": product, "as": person, "method": method, "path": path,
        });
        for (name, value) in more.as_object().unwrap() {
            step[name] = value.clone();
        }
        step
    };
    let mut steps = vec![
        step(
            "staff-status".into(),
            "casework",
            "administrator",
            "POST",
            "/v1/directory/bootstrap".into(),
            serde_json::json!({
                "headers": {"If-Match": "\"0\"", "Idempotency-Key": "staff-status"},
                "body": {"teamId": "reviewers", "supervisors": [], "queueId": "reviews",
                    "staff": [{"issuer": "{{run.issuer}}", "subject": "staff"}]},
                "expect": {"status": 200},
                "capture": {"directory": {"type": "pointer", "pointer": "/revision"}},
            }),
        ),
        step(
            "staff-label".into(),
            "casework",
            "administrator",
            "PUT",
            "/v1/directory/teams/label-reviewers".into(),
            serde_json::json!({
                "headers": {"If-Match": "\"{{directory}}\"", "Idempotency-Key": "staff-label"},
                "body": {"supervisors": [], "servedQueues": ["label-reviews"],
                    "staff": [{"issuer": "{{run.issuer}}", "subject": "label-staff"}]},
                "expect": {"status": 200},
            }),
        ),
        step(
            "create-record".into(),
            "breg",
            "operator",
            "POST",
            "/v1/records/records".into(),
            serde_json::json!({
                "headers": {"Idempotency-Key": "create-record"},
                "body": {"data": {"code": "TWO-DESKS", "registrationNumber": "TWO-DESKS",
                    "status": "retired", "label": "Before"}},
                "expect": {"status": 201},
                "capture": {"record": {"type": "pointer", "pointer": "/data/recordId"}},
            }),
        ),
    ];
    for (desk, input, value) in [("status", "status", "active"), ("label", "label", "After")] {
        steps.push(step(
            format!("start-{desk}"),
            "breg",
            "operator",
            "POST",
            format!("/v1/actions/correct-{desk}/proposals"),
            serde_json::json!({
                "headers": {"Idempotency-Key": format!("start-{desk}")},
                "body": {"input": {"subjectId": "{{record}}", (input): value}},
                "expect": {"status": 201},
                "capture": {
                    (format!("proposal-{desk}")): {"type": "pointer", "pointer": "/id"},
                    (format!("draft-{desk}")): {"type": "header", "header": "etag"},
                },
            }),
        ));
        steps.push(step(
            format!("submit-{desk}"),
            "breg",
            "operator",
            "POST",
            format!("/v1/proposals/{{{{proposal-{desk}}}}}/submit"),
            serde_json::json!({
                "headers": {"If-Match": format!("{{{{draft-{desk}}}}}"),
                    "Idempotency-Key": format!("submit-{desk}")},
                "body": {}, "expect": {"status": 200, "json": {"/state": "submitted"}},
            }),
        ));
    }
    let desks = [
        ("status", "reviewer", "reviews", "label-staff"),
        ("label", "label-staff", "label-reviews", "reviewer"),
    ];
    for (desk, own, queue, _) in desks {
        let found = |pointer: &str| {
            serde_json::json!({
                "type": "find", "find": "/items", "pointer": pointer,
                "where": {"pointer": "/subject/id", "equals": format!("{{{{proposal-{desk}}}}}")},
            })
        };
        steps.push(step(
            format!("find-{desk}"),
            "casework",
            own,
            "GET",
            format!("/v1/review-tasks?queue={queue}"),
            serde_json::json!({
                "expect": {"status": 200},
                "poll": {"maximumWaitMilliseconds": 60000, "pollIntervalMilliseconds": 500},
                "capture": {
                    (format!("task-{desk}")): found("/taskId"),
                    (format!("revision-{desk}")): found("/revision"),
                },
            }),
        ));
        // The other desk's case is not in this reviewer's list.
        steps.push(step(
            format!("list-{desk}"),
            "casework",
            own,
            "GET",
            "/v1/review-tasks".into(),
            serde_json::json!({
                "expect": {"status": 200, "json": {
                    "/items/0/taskId": format!("{{{{task-{desk}}}}}")},
                    "checks": [{"pointer": "/items", "length": 1}]},
            }),
        ));
    }
    for (desk, own, _, other) in desks {
        let task = format!("/v1/review-tasks/{{{{task-{desk}}}}}");
        let headers = |key: &str, revision: &str| {
            serde_json::json!({"Idempotency-Key": key,
                "If-Match": format!("\"{{{{{revision}-{desk}}}}}\"")})
        };
        let approve = serde_json::json!({"decision": {"type": "approve", "outcome": "approved"}});
        for (what, method, path, key, body) in [
            ("read", "GET", task.clone(), None, None),
            ("context", "GET", format!("{task}/context"), None, None),
            (
                "claim",
                "POST",
                format!("{task}/claim"),
                Some("claim"),
                None,
            ),
            (
                "decide",
                "POST",
                format!("{task}/decisions"),
                Some("decide"),
                Some(approve.clone()),
            ),
        ] {
            let mut more =
                serde_json::json!({"expect": {"status": 404, "code": "request.not-found"}});
            if let Some(key) = key {
                more["headers"] = headers(&format!("other-{key}-{desk}"), "revision");
            }
            if let Some(body) = body {
                more["body"] = body;
            }
            steps.push(step(
                format!("other-{what}-{desk}"),
                "casework",
                other,
                method,
                path,
                more,
            ));
        }
        steps.push(step(
            format!("context-{desk}"), "casework", own, "GET", format!("{task}/context"),
            serde_json::json!({
                "expect": {"status": 200, "json": {
                    (format!("/context/projection/display/proposed{}", if desk == "status" { "Status" } else { "Label" })):
                        if desk == "status" { "active" } else { "After" }}},
            }),
        ));
        let key = format!("claim-{desk}");
        steps.push(step(
            key.clone(), "casework", own, "POST", format!("{task}/claim"),
            serde_json::json!({
                "headers": headers(&key, "revision"), "expect": {"status": 200},
                "capture": {(format!("claimed-{desk}")): {"type": "pointer", "pointer": "/revision"}},
            }),
        ));
        steps.push(step(
            format!("decide-{desk}"),
            "casework",
            own,
            "POST",
            format!("{task}/decisions"),
            serde_json::json!({
                "headers": headers(&format!("decide-{desk}"), "claimed"),
                "body": approve, "expect": {"status": 204},
            }),
        ));
    }
    // Each decision reaches BReg through its own provider and authority.
    for desk in ["status", "label"] {
        steps.push(step(
            format!("decided-{desk}"),
            "breg",
            "operator",
            "GET",
            format!("/v1/proposals/{{{{proposal-{desk}}}}}"),
            serde_json::json!({
                "expect": {"status": 200, "json": {"/decision/status": "approved"}},
                "poll": {"maximumWaitMilliseconds": 60000, "pollIntervalMilliseconds": 500},
            }),
        ));
    }
    serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
        "kind": "RStackJourneys",
        "journeys": [{"id": "two-desks", "steps": steps}],
    })
}

/// `rstack dev` with the real Docker CLI and the runtimes built beside it.
fn managed_dev_run(state: &std::path::Path) -> Command {
    let mut command = rstack_dev(state, true);
    command
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("RSTACK_BREG_BIN", host("breg"))
        .env("RSTACK_CASEWORKCTL_BIN", host("caseworkctl"))
        .env("RSTACK_CASEWORK_BIN", host("casework"))
        .env("RSTACK_SESSION_BIN", host("registry-session"));
    command
}
