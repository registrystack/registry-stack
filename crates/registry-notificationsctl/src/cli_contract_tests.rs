// SPDX-License-Identifier: Apache-2.0

//! Conformance gate for the `notificationsctl --format json` report envelope.

use super::*;
use std::path::Path;

use registry_platform_audit::{
    operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS, InvalidOperatorReference,
};

fn invoke(arguments: impl IntoIterator<Item = OsString>) -> (ExitCode, Value) {
    let mut args = vec![
        OsString::from("notificationsctl"),
        OsString::from("--format=json"),
    ];
    args.extend(arguments);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = main_entry_from(args, &mut stdout, &mut stderr);
    assert!(
        stderr.is_empty(),
        "JSON command wrote stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    let report = serde_json::from_slice(&stdout).unwrap_or_else(|error| {
        panic!(
            "command stdout is JSON: {error}: {}",
            String::from_utf8_lossy(&stdout)
        )
    });
    assert_envelope(&stdout, &report, exit);
    (exit, report)
}

#[test]
fn legacy_dev_is_an_unknown_subcommand() {
    let refusal = Cli::try_parse_from(["notificationsctl", "dev"]).unwrap_err();
    assert_eq!(refusal.kind(), clap::error::ErrorKind::InvalidSubcommand);
    assert!(Cli::command()
        .render_long_help()
        .to_string()
        .contains("Use rstack dev"));
}

/// Every JSON report opens with `ok`, `command`, and `status` in that order;
/// `ok` is true exactly when the process exits zero, and a report that is not
/// ok carries at least one diagnostic naming the next step.
fn assert_envelope(stdout: &[u8], report: &Value, exit: ExitCode) {
    let text = String::from_utf8_lossy(stdout);
    let head = text
        .lines()
        .filter_map(|line| line.strip_prefix("  \""))
        .filter_map(|line| line.split_once('"').map(|(key, _)| key))
        .take(3)
        .collect::<Vec<_>>();
    assert_eq!(head, ["ok", "command", "status"], "{text}");
    assert_eq!(report["ok"], json!(exit == ExitCode::SUCCESS), "{text}");
    if exit != ExitCode::SUCCESS {
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
        assert!(!diagnostics.is_empty(), "{text}");
        for diagnostic in diagnostics {
            assert!(
                diagnostic["severity"] == "error"
                    || (report["command"] == "check" && diagnostic["severity"] == "warning"),
                "{text}"
            );
            // The empty pointer names the document's root (CFG-DIAG-1).
            assert!(diagnostic["path"].is_string(), "path: {text}");
            for member in ["code", "artifact", "message", "suggestedAction"] {
                assert!(
                    diagnostic[member]
                        .as_str()
                        .is_some_and(|value| !value.is_empty()),
                    "{member}: {text}"
                );
            }
        }
    }
}

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn path_arguments(values: &[&str], path: &Path) -> Vec<OsString> {
    let mut all = arguments(values);
    all.push(path.as_os_str().to_owned());
    all
}

#[test]
fn api_and_connection_commands_are_exposed() {
    assert!(Cli::try_parse_from([
        "notificationsctl",
        "api",
        "/ready",
        "project",
        "--url",
        "http://127.0.0.1:9",
        "--header",
        "@header.txt",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "notificationsctl",
        "api",
        "/ready",
        "--client",
        "case-system",
    ])
    .is_err());
    assert!(Cli::try_parse_from(["notificationsctl", "connection", "list",]).is_ok());
}

#[test]
fn api_refuses_report_format_before_resolving_a_connection() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = main_entry_from(
        [
            "notificationsctl",
            "--format=json",
            "api",
            "/ready",
            "--url",
            "http://127.0.0.1:9",
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::from(USAGE_EXIT));
    assert!(stdout.is_empty());
    let stderr = String::from_utf8(stderr).unwrap();
    assert!(
        stderr.contains("HTTP response is written to stdout unchanged"),
        "{stderr}"
    );
    assert!(!stderr.contains("\"diagnostics\""), "{stderr}");
}

/// A temporary directory by its canonical path, which the runtime
/// configuration loader requires.
fn workspace() -> (tempfile::TempDir, PathBuf) {
    let guard = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(guard.path()).unwrap();
    (guard, root)
}

/// A starter authoring project and a template data file its sample accepts.
fn starter(root: &Path) -> (PathBuf, PathBuf) {
    let project = root.join("starter");
    let (exit, report) = invoke(path_arguments(&["init"], &project));
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let data = root.join("data.json");
    std::fs::write(
        &data,
        br#"{"name": "Ada", "day": "2026-10-01", "office": "Central"}"#,
    )
    .unwrap();
    (project, data)
}

#[test]
fn project_check_accepts_an_exact_warning_without_weakening_deny_warnings() {
    let (_guard, root) = workspace();
    let (project, _) = starter(&root);
    let path = project.join("notifications.yaml");
    std::fs::write(
        &path,
        std::fs::read_to_string(&path).unwrap().replacen(
            "requiredScopes: [notifications:send]",
            "requiredScopes: ['*']",
            1,
        ),
    )
    .unwrap();

    let (exit, report) = invoke(arguments(&["check", project.to_str().unwrap()]));
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "notifications.project.wildcard-spelled-item")
        .expect("the project checker reports the explicit wildcard warning");
    let files_without_acceptances = report["filesChecked"].as_u64().unwrap();
    let scope = warning["scope"]
        .as_object()
        .expect("a stable warning scope");

    let (exit, denied) = invoke(arguments(&[
        "check",
        project.to_str().unwrap(),
        "--deny-warnings",
    ]));
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{denied}");

    std::fs::write(
        project.join("check-acceptances.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: notifications.project.wildcard-spelled-item\n    scope:\n      file: {}\n      path: {}\n    reason: This isolated pilot intentionally grants every notifications scope.\n",
            scope["file"].as_str().unwrap(),
            scope["path"].as_str().unwrap(),
        ),
    )
    .unwrap();
    let (exit, accepted) = invoke(arguments(&[
        "check",
        project.to_str().unwrap(),
        "--deny-warnings",
    ]));
    assert_eq!(exit, ExitCode::SUCCESS, "{accepted}");
    assert_eq!(
        accepted["filesChecked"],
        files_without_acceptances + 1,
        "the present acceptance file is counted once"
    );
    let warning = accepted["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "notifications.project.wildcard-spelled-item")
        .unwrap();
    assert_eq!(
        warning["acceptedReason"],
        "This isolated pilot intentionally grants every notifications scope."
    );
}

#[test]
fn combined_project_and_runtime_refusal_keeps_an_accepted_project_warning() {
    let (_guard, root) = workspace();
    let (project, _) = starter(&root);
    let path = project.join("notifications.yaml");
    let source = std::fs::read_to_string(&path).unwrap().replacen(
        "requiredScopes: [notifications:send]",
        "requiredScopes: ['*']",
        1,
    );
    std::fs::write(&path, &source).unwrap();

    let (exit, report) = invoke(arguments(&["check", project.to_str().unwrap()]));
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "notifications.project.wildcard-spelled-item")
        .expect("the project checker reports the explicit wildcard warning");
    let scope = warning["scope"]
        .as_object()
        .expect("a stable warning scope");
    std::fs::write(
        project.join("check-acceptances.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: notifications.project.wildcard-spelled-item\n    scope:\n      file: {}\n      path: {}\n    reason: This isolated pilot intentionally grants every notifications scope.\n",
            scope["file"].as_str().unwrap(),
            scope["path"].as_str().unwrap(),
        ),
    )
    .unwrap();
    std::fs::write(
        &path,
        source.replacen("provider: mail-relay", "provider: unknown-provider", 1),
    )
    .unwrap();

    let missing_runtime = root.join("missing-runtime.yaml");
    let (exit, refused) = invoke(arguments(&[
        "check",
        project.to_str().unwrap(),
        "--runtime-config",
        missing_runtime.to_str().unwrap(),
        "--deny-warnings",
    ]));
    assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT), "{refused}");
    assert!(
        refused["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["severity"] == "error"),
        "{refused}"
    );
    let warning = refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "notifications.project.wildcard-spelled-item")
        .expect("the project warning remains visible beside the errors");
    assert_eq!(
        warning["acceptedReason"],
        "This isolated pilot intentionally grants every notifications scope."
    );
}

/// The arguments of every database command, pointed at a runtime
/// configuration that does not exist, so each one fails before any database.
fn database_commands(missing: &Path) -> Vec<(&'static str, Vec<OsString>)> {
    let id = "0b0b8f1c-7a7e-4c43-9d7e-0f3c5d9a1e2b";
    let with_config = |values: &[&str]| {
        let mut all = arguments(values);
        all.push(OsString::from("--runtime-config"));
        all.push(missing.as_os_str().to_owned());
        all
    };
    vec![
        ("apply", with_config(&["apply"])),
        ("messages list", with_config(&["messages", "list"])),
        ("messages show", with_config(&["messages", "show", id])),
        ("messages retry", with_config(&["messages", "retry", id])),
        (
            "messages settle",
            with_config(&["messages", "settle", id, "--outcome", "sent"]),
        ),
        ("messages cancel", with_config(&["messages", "cancel", id])),
        (
            "messages park-restored",
            with_config(&[
                "messages",
                "park-restored",
                "--accepted-before",
                "2026-01-01T00:00:00Z",
            ]),
        ),
        (
            "retention erase-expired",
            with_config(&[
                "retention",
                "erase-expired",
                "--before",
                "2026-01-01T00:00:00Z",
            ]),
        ),
    ]
}

#[test]
fn every_public_json_report_opens_with_the_envelope() {
    let (_guard, root) = workspace();
    let (project, data) = starter(&root);
    let missing = root.join("missing.yaml");

    let mut runs = vec![
        path_arguments(&["init"], &project),
        path_arguments(&["check"], &project),
        path_arguments(&["check", "--runtime-config"], &missing),
        {
            let mut all = path_arguments(&["package"], &project);
            all.push(OsString::from("--dry-run"));
            all
        },
        {
            let mut all = path_arguments(&["package"], &project);
            all.push(OsString::from("--output"));
            all.push(root.join("combined").into_os_string());
            all.push(OsString::from("--dry-run"));
            all
        },
        {
            let mut all = path_arguments(&["package"], &project);
            all.push(OsString::from("--output"));
            all.push(project.clone().into_os_string());
            all
        },
        {
            let mut all = path_arguments(&["preview", "appointment-reminder", "1"], &project);
            all.extend(arguments(&["--locale", "de"]));
            all.push(OsString::from("--data"));
            all.push(data.clone().into_os_string());
            all
        },
        arguments(&["--not-a-real-argument"]),
        arguments(&["check"]),
    ];
    runs.extend(
        database_commands(&missing)
            .into_iter()
            .map(|(_, arguments)| arguments),
    );
    for arguments in runs {
        // `invoke` holds each report to the envelope.
        let (_, report) = invoke(arguments);
        assert!(report["command"].is_string(), "{report}");
    }
}

/// A successful preview prints the exact bytes the runtime's preview route
/// answers, so it is the one success without the envelope; its refusal
/// carries the envelope like every other failure.
#[test]
fn a_successful_preview_is_the_route_body_and_its_refusal_is_enveloped() {
    let (_guard, root) = workspace();
    let (project, data) = starter(&root);
    let run = |locale: &str| {
        let mut args = vec![
            OsString::from("notificationsctl"),
            OsString::from("--format=json"),
        ];
        args.extend(path_arguments(
            &["preview", "appointment-reminder", "1"],
            &project,
        ));
        args.extend(arguments(&["--locale", locale]));
        args.push(OsString::from("--data"));
        args.push(data.clone().into_os_string());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(args, &mut stdout, &mut stderr);
        assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
        (exit, stdout)
    };
    let (exit, stdout) = run("en");
    assert_eq!(exit, ExitCode::SUCCESS);
    let body: Value = serde_json::from_slice(&stdout).unwrap();
    assert!(body.get("ok").is_none(), "{body}");
    assert!(body.get("command").is_none(), "{body}");

    let (exit, stdout) = run("de");
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
    let report: Value = serde_json::from_slice(&stdout).unwrap();
    assert_envelope(&stdout, &report, exit);
    assert_eq!(report["command"], "preview");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "template.locale-unavailable"
    );
}

#[test]
fn every_report_names_its_command_and_status() {
    let (_guard, root) = workspace();
    let (project, _) = starter(&root);
    let missing = root.join("missing.yaml");

    let (_, init) = invoke(path_arguments(&["init"], &root.join("second")));
    assert_eq!(
        (&init["command"], &init["status"]),
        (&json!("init"), &json!("complete"))
    );
    let (_, check) = invoke(path_arguments(&["check"], &project));
    assert_eq!(
        (&check["command"], &check["status"]),
        (&json!("check"), &json!("complete"))
    );
    let mut package = path_arguments(&["package"], &project);
    package.push(OsString::from("--dry-run"));
    let (_, package) = invoke(package);
    assert_eq!(
        (&package["command"], &package["status"]),
        (&json!("package"), &json!("complete"))
    );
    assert_eq!(package["dryRun"], true);
    assert!(package.get("output").is_none(), "{package}");

    for (command, arguments) in database_commands(&missing) {
        let (exit, report) = invoke(arguments);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT), "{report}");
        assert_eq!(report["command"], command, "{report}");
        assert_eq!(report["status"], "operational-failure", "{report}");
    }
}

#[test]
fn a_failure_without_its_own_report_is_named_by_its_exit_class() {
    let (_guard, root) = workspace();
    let (project, _) = starter(&root);

    let (exit, report) = invoke(arguments(&["check"]));
    assert_eq!(exit, ExitCode::from(USAGE_EXIT));
    assert_eq!(report["command"], "usage");
    assert_eq!(report["status"], "usage-error");
    assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
    assert_eq!(report["diagnostics"][0]["artifact"], "command-arguments");
    assert_eq!(report["diagnostics"][0]["path"], "arguments");

    let (exit, report) = invoke(path_arguments(
        &["check", "--runtime-config"],
        &root.join("missing.yaml"),
    ));
    assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
    assert_eq!(report["command"], "check");
    assert_eq!(report["status"], "operational-failure");

    let (exit, report) = invoke(path_arguments(&["init"], &project));
    assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
    assert_eq!(report["command"], "init");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["diagnostics"][0]["code"], "init.exists");
}

#[test]
fn the_retired_project_flag_is_refused_and_positional_project_is_accepted() {
    let (_guard, root) = workspace();
    let (project, data) = starter(&root);
    let output = root.join("contracts.json");

    // Positional PROJECT is accepted on check.
    let (exit, report) = invoke(path_arguments(&["check"], &project));
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["command"], "check");
    assert_eq!(report["project"], json!(project));

    // Retired --project flag is refused with exit 2 on check, preview, and
    // generate templates, without repeating the path or suggesting --project.
    let retired_cases: [Vec<OsString>; 3] = [
        path_arguments(&["check", "--project"], &project),
        {
            let mut all = path_arguments(&["preview", "--project"], &project);
            all.extend(arguments(&["appointment-reminder", "1", "--locale", "en"]));
            all.push(OsString::from("--data"));
            all.push(data.clone().into_os_string());
            all
        },
        {
            let mut all = path_arguments(&["generate", "templates", "--project"], &project);
            all.push(OsString::from("--output"));
            all.push(output.clone().into_os_string());
            all
        },
    ];
    for case in retired_cases {
        let (exit, report) = invoke(case.clone());
        assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{report}");
        assert_eq!(report["command"], "usage");
        assert_eq!(report["status"], "usage-error");
        assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(
            message.contains("unexpected argument --project"),
            "{message}"
        );
        assert!(
            !message.contains(project.to_str().unwrap()),
            "the directory is not repeated: {message}"
        );
        assert!(!message.contains("did you mean"), "{message}");

        let mut human_args = vec![OsString::from("notificationsctl")];
        human_args.extend(case);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(human_args, &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::from(USAGE_EXIT));
        assert!(stdout.is_empty());
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stderr.contains("unexpected argument --project"), "{stderr}");
        assert!(!stderr.contains(project.to_str().unwrap()), "{stderr}");
        assert!(!stderr.contains("did you mean"), "{stderr}");
    }
    assert!(!output.exists());

    // An extra bare directory argument is refused without repeating the path or
    // suggesting the retired flag.
    let mut extra = path_arguments(&["check"], &project);
    extra.push(root.as_os_str().to_owned());
    let (exit, report) = invoke(extra);
    assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{report}");
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(!message.contains(root.to_str().unwrap()), "{message}");
    assert!(!message.contains("did you mean"), "{message}");
}

#[test]
fn a_usage_error_never_repeats_a_rejected_argument_value() {
    let sentinel = "sentinel-7f3a9c";
    let unknown = format!("--reason={sentinel}");
    let refusals: [(&[&str], &str); 6] = [
        (
            &[
                "messages",
                "show",
                sentinel,
                "--runtime-config",
                "runtime.yaml",
            ],
            "<MESSAGE_ID>",
        ),
        (
            &[
                "messages",
                "park-restored",
                "--runtime-config",
                "runtime.yaml",
                "--accepted-before",
                sentinel,
            ],
            "--accepted-before",
        ),
        (
            &[
                "retention",
                "erase-expired",
                "--runtime-config",
                "runtime.yaml",
                "--before",
                sentinel,
            ],
            "--before",
        ),
        (
            &[
                "messages",
                "list",
                "--runtime-config",
                "runtime.yaml",
                "--limit",
                sentinel,
            ],
            "--limit",
        ),
        (
            &[
                "messages",
                "list",
                "--runtime-config",
                "runtime.yaml",
                "--status",
                sentinel,
            ],
            "--status",
        ),
        (&["check", "project", &unknown], "--reason"),
    ];
    for (arguments, argument) in refusals {
        for format in ["human", "json"] {
            let mut all = vec![
                OsString::from("notificationsctl"),
                OsString::from("--format"),
            ];
            all.push(OsString::from(format));
            all.extend(arguments.iter().map(OsString::from));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = main_entry_from(all, &mut stdout, &mut stderr);
            let output = format!(
                "{}{}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            );
            assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{output}");
            assert!(!output.contains(sentinel), "{output}");
            assert!(output.contains(argument), "{output}");
            assert!(output.contains("--help"), "{output}");
            if format == "human" {
                assert!(stdout.is_empty(), "{output}");
            } else {
                assert!(stderr.is_empty(), "{output}");
            }
        }
    }
}

#[test]
fn a_validator_reason_survives_as_the_usage_message() {
    let refusals: [(&[&str], &str); 2] = [
        (
            &[
                "retention",
                "erase-expired",
                "--runtime-config",
                "runtime.yaml",
                "--before",
                "last-tuesday",
            ],
            "invalid value for --before <RFC3339>: expected an RFC 3339 instant such as 2026-09-01T00:00:00Z",
        ),
        (
            &[
                "messages",
                "show",
                "not-a-message-id",
                "--runtime-config",
                "runtime.yaml",
            ],
            "invalid value for <MESSAGE_ID>: expected a UUID",
        ),
    ];
    for (arguments, message) in refusals {
        let (exit, report) = invoke(arguments.iter().map(OsString::from));
        assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{report}");
        let reported = report["diagnostics"][0]["message"].as_str().unwrap();
        assert_eq!(
            reported,
            format!("{message}\n\nFor more information, try '--help'.")
        );

        let mut all = vec![OsString::from("notificationsctl")];
        all.extend(arguments.iter().map(OsString::from));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(all, &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::from(USAGE_EXIT));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("error: {reported}\n  next: {USAGE_ACTION}\n")
        );
    }
}

/// CFG-NAME-2: every `artifact` word a refusal names is lowercase kebab-case.
#[test]
fn every_artifact_word_a_refusal_names_is_kebab_case() {
    fn kebab(word: &str) -> bool {
        word.starts_with(|first: char| first.is_ascii_lowercase())
            && word.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
    }

    // A code whose artifact does not depend on the exit class.
    let by_code = [
        ("usage.invalid", "command-arguments"),
        (
            "notificationsctl.activation.invalid-reference",
            "command-arguments",
        ),
        ("retention.future-cutoff", "command-arguments"),
        ("message.future-cutoff", "command-arguments"),
        ("init.exists", "filesystem"),
        ("init.write-failed", "filesystem"),
        ("package.refused", "package-output"),
        ("config.refused", "runtime-configuration"),
        ("data.unreadable", "template-data"),
        ("data.invalid", "template-data"),
        ("runtime.unavailable", "runtime-dependency"),
        ("output.failed", "runtime-dependency"),
        ("package.outcome-unknown", "database"),
        ("database.unavailable", "database"),
        ("retention.outcome-unknown", "database"),
        ("message.park-outcome-unknown", "database"),
        ("audit.unconfirmed", "audit"),
        ("audit.unavailable", "audit"),
        (
            "notificationsctl.activation.not-activated",
            "database-activation",
        ),
        (
            "notificationsctl.activation.package-not-active",
            "database-activation",
        ),
        (
            "notificationsctl.activation.grants-stale",
            "database-activation",
        ),
        (
            "notificationsctl.activation.database-id-mismatch",
            "database-activation",
        ),
        (
            "notificationsctl.activation.role-mode-weakened",
            "database-activation",
        ),
        (
            "notificationsctl.activation.ledger-unreadable",
            "database-activation",
        ),
        (
            "notificationsctl.activation.schema-newer",
            "database-activation",
        ),
        (
            "notificationsctl.activation.schema-invalid",
            "database-activation",
        ),
        ("message.not-found", "message"),
        ("message.not-eligible", "message"),
        ("message.dispatch-started", "message"),
        ("message.changed", "message"),
        ("message.outcome-unknown", "message"),
    ];
    for (code, artifact) in by_code {
        for exit in [DOMAIN_REFUSAL_EXIT, OPERATIONAL_FAILURE_EXIT] {
            let (word, _) = guidance(code, exit);
            assert_eq!(word, artifact, "{code}");
            assert!(kebab(word), "{code} names the artifact {word}");
        }
    }

    // A code without its own entry is named by its exit class.
    let (word, _) = guidance("a.code.without.an.entry", OPERATIONAL_FAILURE_EXIT);
    assert_eq!(word, "runtime-dependency");
    let (word, _) = guidance("a.code.without.an.entry", DOMAIN_REFUSAL_EXIT);
    assert_eq!(word, "notifications-package");
}

fn assert_apply_usage_refusal(
    case: &str,
    missing: &Path,
    extra: &[&str],
    reason: &str,
    leak: Option<&str>,
) {
    let flag = "--operator-reference";
    for format in ["human", "json"] {
        let mut all = arguments(&["notificationsctl", "--format", format]);
        all.extend(path_arguments(&["apply", "--runtime-config"], missing));
        all.extend(arguments(extra));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = main_entry_from(all, &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{case} ({format})");
        let text = if format == "human" {
            assert!(stdout.is_empty(), "human stdout: {case}");
            String::from_utf8_lossy(&stderr)
        } else {
            assert!(stderr.is_empty(), "json stderr: {case}");
            String::from_utf8_lossy(&stdout)
        };
        assert!(
            text.contains(flag)
                && text.contains("--help")
                && text.contains(reason)
                && leak.is_none_or(|token| !text.contains(token)),
            "{case} ({format})"
        );
        if format == "json" {
            let Ok(report) = serde_json::from_slice::<Value>(&stdout) else {
                panic!("invalid json: {case}");
            };
            let diag = &report["diagnostics"][0];
            assert!(
                text.starts_with(
                    "{\n  \"ok\": false,\n  \"command\": \"usage\",\n  \"status\": \"usage-error\","
                ) && diag["code"] == "usage.invalid"
                    && diag["artifact"] == "command-arguments"
                    && diag["path"] == "arguments"
                    && diag["message"]
                        .as_str()
                        .is_some_and(|m| m.contains(flag) && m.contains(reason))
                    && diag["suggestedAction"]
                        .as_str()
                        .is_some_and(|a| a.contains("--help")),
                "usage json envelope: {case}"
            );
        }
    }
}

#[test]
fn apply_accepts_shared_operator_references_unmodified_and_spaced_backups() {
    let (_guard, root) = workspace();
    let missing = root.join("missing.yaml");
    let max_op = format!(
        "A.b_c:d/e#f-{}",
        "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 12)
    );
    let backup = format!("snapshot {}", "x".repeat(256 - 9));
    assert_eq!(
        (max_op.len(), backup.len()),
        (MAXIMUM_OPERATOR_REFERENCE_CHARS, 256)
    );

    for (case, operator) in [
        ("absent", None),
        ("1-lower", Some("a")),
        ("1-digit", Some("7")),
        ("1-upper", Some("Z")),
        ("mixed-case-punctuation", Some("A.b_c:d/e#f-g")),
        ("64-char", Some(max_op.as_str())),
    ] {
        let mut args = path_arguments(&["apply", "--runtime-config"], &missing);
        args.extend(arguments(&["--backup", &backup]));
        if let Some(value) = operator {
            args.extend(arguments(&["--operator-reference", value]));
        }
        let Ok(Cli {
            command: Command::Apply(parsed),
            ..
        }) = Cli::try_parse_from(
            std::iter::once(OsString::from("notificationsctl")).chain(args.iter().cloned()),
        )
        else {
            panic!("expected valid apply parse: {case}");
        };
        assert!(
            parsed.operator_reference.as_ref().map(AsRef::<str>::as_ref) == operator
                && parsed.backups == [backup.as_str()],
            "parsed apply args altered: {case}"
        );
        let (exit, report) = invoke(args);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT), "{case}");
        assert_eq!(
            (&report["command"], &report["status"]),
            (&json!("apply"), &json!("operational-failure")),
            "{case}"
        );
    }
}

#[test]
fn apply_refuses_invalid_operator_reference_at_usage_before_config_load() {
    let (_guard, root) = workspace();
    let missing = root.join("missing.yaml");
    let guidance = InvalidOperatorReference.to_string();
    let sentinel = "sentinel-7f3a9c";
    let too_long = format!(
        "A{sentinel}{}",
        "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - sentinel.len())
    );
    assert_eq!(too_long.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);

    let refuse = |case: &str, extra: &[&str], leak: Option<&str>| {
        assert_apply_usage_refusal(case, &missing, extra, &guidance, leak);
    };
    for mark in ['.', '_', ':', '/', '#'] {
        let value = format!("{mark}{sentinel}");
        refuse(
            &format!("lead-{mark}"),
            &["--operator-reference", &value],
            Some(sentinel),
        );
    }
    refuse(
        "lead-hyphen",
        &[&format!("--operator-reference=-{sentinel}")],
        Some(sentinel),
    );
    for (case, value) in [
        ("blank", String::new()),
        ("65-char", too_long),
        ("internal-space", format!("change {sentinel}")),
        ("lead-space", format!(" {sentinel}")),
        ("trail-space", format!("{sentinel} ")),
        ("lead-tab", format!("\t{sentinel}")),
        ("trail-tab", format!("{sentinel}\t")),
        ("newline", format!("{sentinel}\n42")),
        ("cr", format!("{sentinel}\r")),
        ("nul", format!("{sentinel}\u{0}42")),
        ("non-ascii-trail", format!("{sentinel}-é")),
        ("non-ascii-lead", "Ö1".to_owned()),
        ("non-ascii-zwsp", format!("{sentinel}\u{200b}")),
        ("disallowed-punct", format!("{sentinel}@42")),
    ] {
        let leak = value
            .contains(sentinel)
            .then_some(sentinel)
            .or_else(|| (!value.is_empty()).then_some(value.as_str()));
        refuse(case, &["--operator-reference", &value], leak);
    }
}

#[test]
fn retention_preview_and_apply_render_notice_only_on_human_preview_stderr() {
    let preview_notice = "Preview only. Nothing was erased. Pass --apply to erase.";
    let render = |applied: bool, format: OutputFormat| -> (ExitCode, String, String) {
        let outcome = Outcome::new(
            json!({
                "ok": true,
                "runtimeConfig": "/etc/notifications/runtime.yaml",
                "before": "2026-09-01T00:00:00Z",
                "applied": applied,
                "payloads": 2,
                "records": 1,
                "submissionReceipts": 3,
                "retention": {
                    "payloadRetentionDays": 7,
                    "recordRetentionDays": 90,
                    "receiptRetentionDays": 30,
                },
            }),
            View::Retention,
        );
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = finish_with_posture(
            &outcome,
            "retention erase-expired",
            format,
            &mut stdout,
            &mut stderr,
            Some(registry_notifications::config::DEFAULT_POSTURE),
        );
        (
            exit,
            String::from_utf8(stdout).expect("utf-8 stdout"),
            String::from_utf8(stderr).expect("utf-8 stderr"),
        )
    };

    // Human preview: due counts on stdout with no apply hint on stdout, exact
    // ordinary preview notice as the final line on stderr, exit 0 (CFG-CLI-2).
    let (exit, stdout, stderr) = render(false, OutputFormat::Human);
    assert_eq!(exit, ExitCode::SUCCESS);
    assert_eq!(
        stdout,
        "before: 2026-09-01T00:00:00Z\npayloads due: 2\nrecords due: 1\nsubmission receipts due: 3\n"
    );
    assert_eq!(stderr.lines().last(), Some(preview_notice), "{stderr:?}");

    // Human apply: erased counts on stdout and no preview notice on stdout or stderr.
    let (exit, stdout, stderr) = render(true, OutputFormat::Human);
    assert_eq!(exit, ExitCode::SUCCESS);
    assert_eq!(
        stdout,
        "before: 2026-09-01T00:00:00Z\npayloads erased: 2\nrecords erased: 1\nsubmission receipts erased: 3\n"
    );
    assert!(stderr.is_empty(), "human apply wrote stderr: {stderr}");

    // JSON preview and apply: standard envelope, matching applied flag, and empty stderr.
    for applied in [false, true] {
        let (exit, stdout, stderr) = render(applied, OutputFormat::Json);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty(), "JSON retention wrote stderr: {stderr}");
        let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
        assert_envelope(stdout.as_bytes(), &report, exit);
        assert_eq!(report["command"], "retention erase-expired");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["applied"], applied);
        assert_eq!(report["payloads"], 2);
        assert_eq!(report["records"], 1);
        assert_eq!(report["submissionReceipts"], 3);
    }
}

#[test]
fn park_restored_renders_its_counts_and_the_preview_notice_only_on_human_stderr() {
    let render = |applied: bool, format: OutputFormat| {
        let outcome = Outcome::new(
            json!({
                "ok": true,
                "runtimeConfig": "/etc/notifications/runtime.yaml",
                "acceptedBefore": "2026-09-01T00:00:00Z",
                "applied": applied,
                "queued": 3,
                "sending": 1,
                "scheduled": 2,
                "acceptedLater": 4,
            }),
            View::ParkRestored,
        );
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = finish_with_posture(
            &outcome,
            "messages park-restored",
            format,
            &mut stdout,
            &mut stderr,
            Some(registry_notifications::config::DEFAULT_POSTURE),
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        (
            String::from_utf8(stdout).expect("utf-8 stdout"),
            String::from_utf8(stderr).expect("utf-8 stderr"),
        )
    };

    let (stdout, stderr) = render(false, OutputFormat::Human);
    assert_eq!(
        stdout,
        "accepted before: 2026-09-01T00:00:00Z\nqueued messages to mark unknown: 3\n\
         sending messages to mark unknown: 1\n\
         messages left queued, notBefore still to come: 2\n\
         messages left as they are, accepted at or after that time: 4\n"
    );
    assert_eq!(
        stderr.lines().last(),
        Some("Preview only. Nothing was marked. Pass --apply to mark.")
    );

    let (stdout, stderr) = render(true, OutputFormat::Human);
    assert_eq!(
        stdout,
        "accepted before: 2026-09-01T00:00:00Z\nqueued messages marked unknown: 3\n\
         sending messages marked unknown: 1\n\
         messages left queued, notBefore still to come: 2\n\
         messages left as they are, accepted at or after that time: 4\n"
    );
    assert!(stderr.is_empty(), "human apply wrote stderr: {stderr}");

    for applied in [false, true] {
        let (stdout, stderr) = render(applied, OutputFormat::Json);
        assert!(stderr.is_empty(), "JSON report wrote stderr: {stderr}");
        let report: Value = serde_json::from_str(&stdout).expect("valid JSON report");
        assert_envelope(stdout.as_bytes(), &report, ExitCode::SUCCESS);
        assert_eq!(report["command"], "messages park-restored");
        assert_eq!(report["applied"], applied);
    }
}
