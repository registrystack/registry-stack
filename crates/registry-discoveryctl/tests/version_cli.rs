use std::process::Command;

fn run_discoveryctl(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("discoveryctl {} runs: {err}", args.join(" ")));
    let stdout = String::from_utf8(output.stdout).expect("discoveryctl stdout is UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("discoveryctl stderr is UTF-8");
    (output.status.code(), stdout, stderr)
}

fn version_output(args: &[&str]) -> String {
    let (code, stdout, stderr) = run_discoveryctl(args);
    assert_eq!(
        code,
        Some(0),
        "discoveryctl {} failed with {code:?}: stdout={stdout} stderr={stderr}",
        args.join(" ")
    );
    assert!(
        stderr.is_empty(),
        "discoveryctl {} wrote stderr: {stderr}",
        args.join(" ")
    );
    stdout
}

#[test]
fn version_output_uses_the_product_build_identity() {
    let expected = format!(
        "discoveryctl {}\n",
        registry_discoveryctl::build_info::DISPLAY_VERSION
    );
    let invocations: [&[&str]; 10] = [
        &["--version"],
        &["-V"],
        &["--format", "json", "--version"],
        &["--format=json", "--version"],
        &["--format", "human", "--version"],
        &["--format=human", "--version"],
        &["--format", "json", "-V"],
        &["--format=json", "-V"],
        &["--format", "human", "-V"],
        &["--format=human", "-V"],
    ];
    for args in invocations {
        assert_eq!(version_output(args), expected, "args: {args:?}");
    }
}

#[test]
fn invalid_format_and_non_version_global_format_invocations_exit_two() {
    let human_usage_cases: [&[&str]; 6] = [
        &["--format", "yaml", "--version"],
        &["--format=yaml", "--version"],
        &["--format", "--version"],
        &["--unknown", "--version"],
        &["--", "--version"],
        &["--format", "human", "init", "ignored-dir"],
    ];
    for args in human_usage_cases {
        let (code, stdout, stderr) = run_discoveryctl(args);
        assert_eq!(
            code,
            Some(2),
            "args={args:?} stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.is_empty(), "args={args:?} stdout={stdout}");
        assert!(
            stderr.starts_with("error[discovery.usage.invalid-arguments]"),
            "args={args:?} stderr={stderr}"
        );
    }

    let json_usage_cases: [&[&str]; 9] = [
        &["--unknown", "--format", "json", "--version"],
        &["--format", "json", "--unknown", "--version"],
        &["--format", "json", "--version", "--unknown"],
        &["--format", "json", "--version", "--"],
        &["--format", "json", "--", "--version"],
        &["--format", "json"],
        &["--format", "json", "--help"],
        &["--format", "json", "init", "ignored-dir"],
        &["check", "--format", "json", "--version"],
    ];
    for args in json_usage_cases {
        let (code, stdout, stderr) = run_discoveryctl(args);
        assert_eq!(
            code,
            Some(2),
            "args={args:?} stdout={stdout} stderr={stderr}"
        );
        assert!(stderr.is_empty(), "args={args:?} stderr={stderr}");
        let report: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("{args:?}: {err}\n{stdout}"));
        assert_eq!(report["ok"], false, "args={args:?} report={report}");
        assert_eq!(report["command"], "usage", "args={args:?} report={report}");
        assert_eq!(
            report["status"], "usage-error",
            "args={args:?} report={report}"
        );
        assert_eq!(
            report["diagnostics"][0]["code"], "discovery.usage.invalid-arguments",
            "args={args:?} report={report}"
        );
    }
}

#[test]
fn an_unmarked_build_is_visibly_a_development_build() {
    if !registry_discoveryctl::build_info::IS_RELEASE_BUILD
        && !registry_discoveryctl::build_info::IS_NIGHTLY_BUILD
    {
        assert_eq!(
            version_output(&["--version"]),
            format!("discoveryctl {}-dev\n", env!("CARGO_PKG_VERSION"))
        );
    }
}
