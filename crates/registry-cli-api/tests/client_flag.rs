// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use clap::{
    error::{ContextKind, ContextValue, ErrorKind},
    Parser,
};
use registry_cli_api::{ApiArgs, ConnectionCommand, UseConnectionArgs};

#[derive(Parser)]
struct Harness {
    #[command(flatten)]
    api: ApiArgs,
}

#[derive(Parser)]
struct ConnectionHarness {
    #[command(subcommand)]
    command: ConnectionCommand,
}

fn parse_api(args: &[&str]) -> ApiArgs {
    Harness::try_parse_from(args)
        .unwrap_or_else(|error| panic!("api arguments {args:?} should parse: {error}"))
        .api
}

fn parse_connection_use(args: &[&str]) -> UseConnectionArgs {
    match ConnectionHarness::try_parse_from(args)
        .unwrap_or_else(|error| panic!("connection use arguments {args:?} should parse: {error}"))
        .command
    {
        ConnectionCommand::Use(args) => args,
        other => panic!("expected connection use subcommand, got {other:?}"),
    }
}

fn assert_unknown_arg<P: Parser>(args: &[&str], expected: &str) {
    let error = P::try_parse_from(args)
        .err()
        .unwrap_or_else(|| panic!("expected parser to refuse {args:?}"));
    assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{error}");
    assert_eq!(error.exit_code(), 2, "{error}");
    assert!(
        matches!(
            error.get(ContextKind::InvalidArg),
            Some(ContextValue::String(actual)) if actual.split('=').next() == Some(expected)
        ),
        "expected unexpected argument {expected:?}, got {error}"
    );
}

#[test]
fn client_flag_is_refused() {
    let error = Harness::try_parse_from(["api", "v1/status", "--client", "operator"])
        .err()
        .expect("--client is not an api argument");
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn api_project_is_optional_trailing_positional() {
    let omitted = parse_api(&["api", "/v1/status"]);
    assert_eq!(omitted.path, "/v1/status");
    assert_eq!(omitted.project, None);

    let explicit = parse_api(&["api", "/v1/status", "./project"]);
    assert_eq!(explicit.path, "/v1/status");
    assert_eq!(explicit.project, Some(PathBuf::from("./project")));

    for args in [
        [
            "api",
            "--method",
            "POST",
            "--include",
            "/v1/status",
            "./project",
        ],
        [
            "api",
            "/v1/status",
            "./project",
            "--method",
            "POST",
            "--include",
        ],
    ] {
        let parsed = parse_api(&args);
        assert_eq!(parsed.path, "/v1/status");
        assert_eq!(parsed.project, Some(PathBuf::from("./project")));
        assert_eq!(parsed.method.as_deref(), Some("POST"));
        assert!(parsed.include);
    }

    let between = parse_api(&[
        "api",
        "/v1/status",
        "--header",
        "Accept: application/json",
        "./project",
    ]);
    assert_eq!(between.path, "/v1/status");
    assert_eq!(between.project, Some(PathBuf::from("./project")));
    assert_eq!(between.header, ["Accept: application/json"]);
}

#[test]
fn api_retains_explicit_project_with_url_or_connection_and_keeps_omission_none() {
    for (flag, value) in [("--url", "https://example.test"), ("--connection", "pilot")] {
        let expected_url = (flag == "--url").then_some(value);
        let expected_connection = (flag == "--connection").then_some(value);
        let assert_case = |args: &[&str], project: Option<&str>| {
            let parsed = parse_api(args);
            assert_eq!(parsed.path, "/v1/status");
            assert_eq!(parsed.project, project.map(PathBuf::from));
            assert_eq!(parsed.url.as_deref(), expected_url);
            assert_eq!(parsed.connection.as_deref(), expected_connection);
        };

        for args in [
            ["api", flag, value, "/v1/status"],
            ["api", "/v1/status", flag, value],
        ] {
            assert_case(&args, None);
        }
        for args in [
            ["api", flag, value, "/v1/status", "./project"],
            ["api", "/v1/status", "./project", flag, value],
        ] {
            assert_case(&args, Some("./project"));
        }
    }
}

#[test]
fn api_refuses_retired_project_flag_and_extra_positional() {
    let retired_flag_cases: &[&[&str]] = &[
        &["api", "/v1/status", "--project", "./project"],
        &["api", "--project", "./project", "/v1/status"],
        &["api", "/v1/status", "--project=./project"],
        &["api", "--project=./project", "/v1/status"],
    ];
    for &args in retired_flag_cases {
        assert_unknown_arg::<Harness>(args, "--project");
    }

    let extra_positional_cases: &[&[&str]] = &[
        &["api", "/v1/status", "./project", "./extra"],
        &[
            "api",
            "--url",
            "https://example.test",
            "/v1/status",
            "./project",
            "./extra",
        ],
    ];
    for &args in extra_positional_cases {
        assert_unknown_arg::<Harness>(args, "./extra");
    }
}

#[test]
fn connection_use_project_is_optional_trailing_positional() {
    let omitted = parse_connection_use(&["connection", "use", "pilot"]);
    assert_eq!(omitted.name, "pilot");
    assert_eq!(omitted.project, None);

    let explicit = parse_connection_use(&["connection", "use", "pilot", "./project"]);
    assert_eq!(explicit.name, "pilot");
    assert_eq!(explicit.project, Some(PathBuf::from("./project")));
}

#[test]
fn connection_use_refuses_retired_project_flag_and_extra_positional() {
    let retired_flag_cases: &[&[&str]] = &[
        &["connection", "use", "pilot", "--project", "./project"],
        &["connection", "use", "--project", "./project", "pilot"],
        &["connection", "use", "pilot", "--project=./project"],
        &["connection", "use", "--project=./project", "pilot"],
    ];
    for &args in retired_flag_cases {
        assert_unknown_arg::<ConnectionHarness>(args, "--project");
    }

    assert_unknown_arg::<ConnectionHarness>(
        &["connection", "use", "pilot", "./project", "./extra"],
        "./extra",
    );
}
