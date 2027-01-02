use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(arguments)
        .output()
        .expect("run rstack")
}

#[test]
fn root_command_metadata_states_the_human_default() {
    let command = registry_rstack::command();
    let format = command
        .get_arguments()
        .find(|argument| argument.get_id() == "format")
        .expect("format option");
    assert_eq!(format.get_default_values(), ["human"]);
}

#[test]
fn version_matches_the_shared_build_identity() {
    let expected = format!("rstack {}\n", registry_platform_buildinfo::DISPLAY_VERSION);
    let invocations: [&[&str]; 4] = [
        &["--version"],
        &["-V"],
        &["--format", "json", "--version"],
        &["--format=json", "--version"],
    ];
    for arguments in invocations {
        let version = run(arguments);
        assert_eq!(
            version.status.code(),
            Some(0),
            "rstack {} failed with {:?}: stdout={} stderr={}",
            arguments.join(" "),
            version.status.code(),
            String::from_utf8_lossy(&version.stdout),
            String::from_utf8_lossy(&version.stderr)
        );
        assert!(
            version.stderr.is_empty(),
            "rstack {} wrote stderr: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&version.stderr)
        );
        assert_eq!(
            String::from_utf8(version.stdout).expect("rstack version output is UTF-8"),
            expected,
            "arguments: {arguments:?}"
        );
    }
}

#[test]
fn component_inventory_names_the_development_programs_without_an_installation() {
    let result = run(&["--format", "json", "components", "list"]);
    assert!(result.status.success());
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let dev = &report["development"];
    assert_eq!(dev["version"], env!("CARGO_PKG_VERSION"));
    let tools = dev["executables"].as_array().unwrap();
    let programs: std::collections::BTreeMap<_, _> = tools
        .iter()
        .map(|item| {
            (
                item["variable"].as_str().unwrap(),
                item["binary"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(programs.len(), tools.len());
    assert_eq!(programs["RSTACK_EVIDENCECTL_BIN"], "evidencectl");
    assert_eq!(programs["RSTACK_SESSION_BIN"], "registry-session");
    assert_eq!(programs["RSTACK_ADAPTER_BIN"], "adapter");
    assert_eq!(
        programs["RSTACK_DOCUMENT_GENERATION_BIN"],
        "registry-document-generation"
    );
    assert_eq!(programs["RSTACK_FLOW_BIN"], "flow");
    assert_eq!(programs["RSTACK_FLOW_HOST_BIN"], "flow-host");
    assert!(!programs.contains_key("RSTACK_MCP_BIN"));
}

#[test]
fn root_help_works_without_an_installation() {
    let help = run(&[]);
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("rstack <product> <action>"));
    assert!(text.contains("components list"));
    assert!(text.contains("breg"));
    assert!(text.contains("evidence"));
}

#[test]
fn offline_help_command_shows_its_own_invocation_and_global_options() {
    let output = run(&["help", "--help"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("Usage: rstack help [OPTIONS] [PRODUCT]"),
        "{help}"
    );
    for option in [
        "--format",
        "--install-root",
        "--bin-dir",
        "--asset-dir",
        "--help",
    ] {
        assert!(help.contains(option), "{help}");
    }
}

#[test]
fn installation_commands_document_and_enforce_the_component_selection() {
    for verb in ["install", "uninstall"] {
        let output = run(&[verb, "--help"]);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains("one or more component names or `--all`"),
            "{help}"
        );

        for arguments in [vec![verb], vec![verb, "breg", "--all"]] {
            let output = run(&arguments);
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("select component names or --all")
            );
        }
    }
}

#[test]
fn dev_check_refuses_retired_project_flag() {
    let output = run(&["dev", "check", "--project", "sample"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected argument '--project'"),
        "{stderr}"
    );
}

#[test]
fn unknown_component_and_duplicate_format_are_usage_failures() {
    let unknown = run(&["install", "bogus"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8(unknown.stderr)
        .unwrap()
        .contains("unknown component"));

    let duplicated = run(&[
        "--format",
        "human",
        "components",
        "list",
        "--format",
        "json",
    ]);
    assert_eq!(duplicated.status.code(), Some(2));
    assert!(duplicated.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&duplicated.stdout).unwrap();
    assert!(report["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--format"));
}

#[test]
fn completions_refuses_an_explicit_report_format_without_emitting_a_script() {
    let output = run(&["completions", "--help"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("rstack completions zsh"), "{help}");
    assert!(!help.contains("--format <FORMAT>"), "{help}");

    let before = run(&["--format", "human", "completions", "zsh"]);
    assert_eq!(before.status.code(), Some(2), "{before:?}");
    assert!(before.stdout.is_empty(), "{before:?}");
    assert!(!String::from_utf8(before.stderr)
        .unwrap()
        .contains("#compdef"));

    let after = run(&["completions", "zsh", "--format", "json"]);
    assert_eq!(after.status.code(), Some(2), "{after:?}");
    assert!(after.stderr.is_empty(), "{after:?}");
    assert!(!String::from_utf8_lossy(&after.stdout).contains("#compdef"));
    let report: serde_json::Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(report["error"]["class"], "usage");
}

#[test]
fn product_names_expose_each_starter_in_offline_help() {
    for name in [
        "booking",
        "document-generation",
        "notifications",
        "evidence",
    ] {
        let output = run(&["help", name, "--format", "json"]);
        assert!(output.status.success(), "{name}: {output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["command"]["invocation"], format!("rstack {name}"));
        assert!(value["command"]["subcommands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cmd| cmd["name"] == "init"));
    }
}

#[test]
fn product_json_help_uses_the_public_command_tree_offline() {
    let output = run(&["help", "evidence", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema_version"], "registry.rstack.help.v1");
    assert_eq!(value["command"]["invocation"], "rstack evidence");
    assert!(value["command"]["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|action| action["name"] == "init"));
    assert!(!String::from_utf8(output.stdout)
        .unwrap()
        .contains("evidencectl"));
}

#[test]
fn manifest_help_rewrites_the_command_without_rewriting_product_prose() {
    let output = run(&["help", "manifest", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"]["invocation"], "rstack manifest");
    assert_eq!(
        report["command"]["subcommands"][0]["about"],
        "Validate one Registry Manifest metadata document"
    );
    assert_eq!(report["command"]["usage"], "rstack manifest <COMMAND>");
}

#[test]
fn product_help_explains_every_argument_and_option() {
    let output = run(&["casework", "provider", "add", "--help"]);
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "Usage: rstack casework provider add [OPTIONS] --breg-project <PROJECT> --action <ACTION> --pattern <PATTERN> <DIRECTORY>\n",
        "Arguments:\n  <DIRECTORY>\n      New Casework directory",
        "  --pattern <PATTERN>\n      Approval stages and outcomes shared with rstack casework init [allowed: single-reviewer-approval, two-peer-approval, technical-check-then-authorization]\n",
        "[default: human] [allowed: human, json, junit]",
    ] {
        assert!(help.contains(expected), "{expected}: {help}");
    }

    let output = run(&["casework", "provider", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("Commands:\n  add      Create an approval project"),
        "{help}"
    );
}

#[test]
fn product_help_says_that_a_command_is_irreversible() {
    let output = run(&["documents", "hook", "discard", "--help"]);
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.starts_with(
            "rstack documents hook discard: End one dead-lettered hook delivery for good, over HTTP. Irreversible: "
        ),
        "{help}"
    );
}

#[test]
fn retired_component_is_refused_before_installation_or_dispatch() {
    for args in [
        ["install", "coordinator"],
        ["help", "coordinator"],
        ["coordinator", "--help"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Coordinator is retired"),
            "{output:?}"
        );
    }
}

#[test]
fn native_text_format_is_local_to_flow() {
    for format in [&["--format", "text"][..], &["--format=text"]] {
        let help = run(&[&["flow", "check", "--help"][..], format].concat());
        assert!(help.status.success(), "{help:?}");
        assert!(String::from_utf8_lossy(&help.stdout).contains("rstack flow check"));

        for args in [
            [format, &["flow", "check", "--help"]].concat(),
            [&["breg", "check", "--help"][..], format].concat(),
            [
                &["--install-root", "flow", "breg", "check", "--help"][..],
                format,
            ]
            .concat(),
        ] {
            let output = run(&args);
            assert_eq!(output.status.code(), Some(2), "{args:?} {output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("human or json"));
        }
    }
}

#[test]
fn flow_help_uses_the_offline_authoring_catalogue() {
    let output = run(&["flow", "check", "--help", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"]["invocation"], "rstack flow check");
    let project = &report["command"]["arguments"][0]["description"];
    assert!(
        project.as_str().unwrap().contains("or flow.yaml"),
        "{project}"
    );
    let format = report["command"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .find(|option| option["display"] == "--format <FORMAT>")
        .unwrap();
    assert_eq!(
        format["possible_values"],
        serde_json::json!(["human", "json"])
    );
    let help = run(&["help", "flow"]);
    assert!(help.status.success(), "{help:?}");
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("rstack flow host"), "{text}");
    assert!(text.contains("rstack flow runtime"), "{text}");
}

#[test]
fn documents_help_is_offline_and_names_the_operator_tool_actions() {
    let output = run(&["help", "documents", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"]["invocation"], "rstack documents");
    let subcommands: Vec<&str> = report["command"]["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["name"].as_str().unwrap())
        .collect();
    assert!(subcommands.contains(&"check"), "{subcommands:?}");
    assert!(subcommands.contains(&"apply"), "{subcommands:?}");
}

#[test]
fn adapter_help_is_offline_and_names_the_author_tool_actions() {
    let output = run(&["help", "adapter", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"]["invocation"], "rstack adapter");
    let subcommands: Vec<&str> = report["command"]["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|command| command["name"].as_str().unwrap())
        .collect();
    assert!(subcommands.contains(&"check"), "{subcommands:?}");
}

#[test]
fn action_help_accepts_json_after_the_product_without_an_installation() {
    let output = run(&["evidence", "check", "--help", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "registry.rstack.help.v1");
    assert_eq!(report["command"]["invocation"], "rstack evidence check");
    assert_eq!(report["command"]["name"], "check");
}

#[test]
fn offline_evidence_runtime_help_does_not_advertise_wrapper_format() {
    let output = run(&["evidence", "runtime", "--help", "--format", "json"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"]["invocation"], "rstack evidence runtime");
    assert!(
        report["command"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .all(|option| option["display"] != "--format <FORMAT>"),
        "{report}"
    );
}

#[test]
fn junit_help_names_only_the_four_supported_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("Only forwarded breg test, casework test, evidence test and evidence fixtures run commands accept junit [default: human]"),
        "{help}"
    );
}

#[test]
fn junit_help_remains_offline_for_breg_and_casework_test() {
    for product in ["breg", "casework"] {
        let output = run(&[product, "test", "--help", "--format=junit"]);
        assert!(output.status.success(), "{product}: {output:?}");
        assert!(output.stderr.is_empty(), "{product}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains(&format!("rstack {product} test")),
            "{stdout}"
        );
    }
}

#[test]
fn evidence_junit_help_remains_offline_for_supported_commands() {
    for arguments in [
        &["--format", "junit", "evidence", "test", "--help"][..],
        &["evidence", "fixtures", "run", "--help", "--format=junit"][..],
    ] {
        let output = run(arguments);
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{arguments:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("rstack evidence"),
            "{arguments:?}: {stdout}"
        );
    }
}

#[test]
fn offline_help_refuses_unknown_surplus_actions_and_options() {
    for arguments in [
        &["evidence", "unknown", "--help"][..],
        &["evidence", "check", "extra", "--help"][..],
        &["evidence", "check", "--unknown", "--help"][..],
        &["evidence", "check", "--help", "--", "extra"][..],
    ] {
        let output = run(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}: {output:?}");
        assert!(!output.stderr.is_empty(), "{arguments:?}: {output:?}");
    }

    for arguments in [
        &["evidence", "check", "extra", "--help", "--format", "json"][..],
        &["evidence", "check", "--unknown", "--help", "--format=json"][..],
    ] {
        let json = run(arguments);
        assert_eq!(json.status.code(), Some(2), "{arguments:?}: {json:?}");
        assert!(json.stderr.is_empty(), "{arguments:?}: {json:?}");
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(report["error"]["class"], "usage");
    }
}

#[test]
fn json_refusal_is_one_stdout_object_with_matching_exit_class() {
    let output = run(&["--format", "json", "install", "bogus"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "registry.rstack.error.v1");
    assert_eq!(report["error"]["class"], "usage");
    assert!(report["error"]["message"]
        .as_str()
        .unwrap()
        .contains("unknown component"));
    assert!(output.stdout.ends_with(b"\n"));

    let duplicated = run(&["--format", "human", "--format=json", "components", "list"]);
    assert_eq!(duplicated.status.code(), Some(2));
    assert!(duplicated.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&duplicated.stdout).unwrap();
    assert_eq!(report["error"]["class"], "usage");
}

#[test]
fn doctor_reports_absent_installation_without_creating_state() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("never-installed");
    let bin = scratch.path().join("bin");
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .args(["doctor", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], "registry.rstack.doctor.v1");
    assert_eq!(report["status"], "refused");
    assert!(!report["problems"].as_array().unwrap().is_empty());
    assert!(!root.exists());
    assert!(!bin.exists());
}

#[test]
fn piped_output_keeps_the_human_default() {
    let scratch = tempfile::tempdir().unwrap();
    let output = run(&[
        "--install-root",
        scratch.path().to_str().unwrap(),
        "components",
        "list",
    ]);
    assert!(output.status.success(), "{output:?}");
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.starts_with("No installation selected."));
    assert!(output.contains("breg: availability unknown, version unavailable, path none"));
    assert!(!output.contains("coordinator:"));
    assert!(output.contains("adapter: availability unknown, version unavailable, path none"));
    assert!(output.contains("session: availability unknown, version unavailable, path none"));
    assert!(output.contains("compact: availability unknown, version unavailable, path none"));
    assert!(output.contains("documents: availability unknown, version unavailable, path none"));
}

#[test]
fn unselected_component_inventory_has_stable_detail_fields() {
    let scratch = tempfile::tempdir().unwrap();
    let output = run(&[
        "--install-root",
        scratch.path().join("absent").to_str().unwrap(),
        "components",
        "list",
        "--format",
        "json",
    ]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let components = report["components"].as_array().unwrap();
    assert_eq!(components.len(), 13);
    assert!(components
        .iter()
        .any(|component| component["name"] == "flow"));
    assert!(components
        .iter()
        .any(|component| component["name"] == "session"));
    assert!(components
        .iter()
        .any(|component| component["name"] == "documents"));
    assert!(components.iter().all(|component| {
        component["version"].is_null()
            && component["path"].is_null()
            && component["available"].is_null()
    }));
}

#[test]
fn closed_report_output_is_an_operational_failure() {
    let scratch = tempfile::tempdir().unwrap();
    for format in ["human", "json"] {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        let writer: OwnedFd = writer.into();
        let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
            .stdout(Stdio::from(writer))
            .args([
                "--install-root",
                scratch.path().to_str().unwrap(),
                "--format",
                format,
                "components",
                "list",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("cannot write"));
    }
}

#[test]
fn update_uses_dry_run_without_preview_alias_and_preserves_generator_flags() {
    let command = registry_rstack::command();
    let update = command
        .get_subcommands()
        .find(|sub| sub.get_name() == "update")
        .expect("update subcommand");
    let dry_run = update
        .get_arguments()
        .find(|arg| arg.get_long() == Some("dry-run"))
        .expect("update --dry-run option");
    assert!(dry_run.get_all_aliases().is_none_or(|a| a.is_empty()));
    assert!(update.get_arguments().all(|arg| {
        arg.get_long() != Some("preview")
            && !arg
                .get_all_aliases()
                .is_some_and(|a| a.contains(&"preview"))
    }));

    for (args, present, absent) in [
        (
            &["update", "--help"][..],
            &["--dry-run"][..],
            &["--preview"][..],
        ),
        (
            &["service", "access-report", "--help"],
            &["--write", "--check"],
            &[],
        ),
    ] {
        let out = run(args);
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(present.iter().all(|f| text.contains(f)), "{text}");
        assert!(absent.iter().all(|f| !text.contains(f)), "{text}");
    }

    let old_human = run(&["update", "--release", "v0.60.0", "--preview"]);
    assert_eq!(old_human.status.code(), Some(2), "{old_human:?}");
    assert!(old_human.stdout.is_empty());
    assert!(String::from_utf8_lossy(&old_human.stderr).contains("--preview"));

    let scratch = tempfile::tempdir().unwrap();
    let (root, bin) = (scratch.path().join("absent"), scratch.path().join("bin"));
    let (root_s, bin_s) = (root.to_str().unwrap(), bin.to_str().unwrap());
    let cases = [
        (
            vec![
                "--format",
                "json",
                "update",
                "--release",
                "v0.60.0",
                "--preview",
            ],
            2,
            "usage",
            "--preview",
        ),
        (
            vec![
                "--install-root",
                root_s,
                "--bin-dir",
                bin_s,
                "--format",
                "json",
                "update",
                "--release",
                "v0.60.0",
                "--dry-run",
            ],
            1,
            "domain",
            "no installation is selected",
        ),
    ];
    for (args, code, class, needle) in cases {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["schema_version"], "registry.rstack.error.v1");
        assert_eq!(report["error"]["class"], class);
        assert!(
            report["error"]["message"]
                .as_str()
                .unwrap()
                .contains(needle),
            "{report}"
        );
    }
    assert!(!root.exists() && !bin.exists());
}
