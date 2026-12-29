// SPDX-License-Identifier: Apache-2.0

use registry_language_server::authoring::{self, Mode};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some(std::ffi::OsStr::new("--native-authoring")) {
        let (reply, status) = registry_language_server::native_authoring::run(args);
        println!("{reply}");
        std::process::exit(status);
    }
    let second = args.next();
    if args.next().is_some() {
        return invalid_arguments();
    }
    match (first, second) {
        (Some(arg), None) if arg == "--authoring-capabilities" => {
            return authoring::run(Mode::Capabilities)
        }
        (Some(arg), None) if arg == "--authoring-schemas" => return authoring::run(Mode::Schemas),
        (Some(arg), None) if arg == "--authoring-prepare" => return authoring::run(Mode::Prepare),
        (Some(arg), None) if arg == "--authoring-review" => return authoring::run(Mode::Review),
        (Some(arg), None) if arg == "--authoring-snapshot" => {
            return authoring::run(Mode::Snapshot)
        }
        (Some(arg), selection) if arg == "--authoring-query" => {
            let selection = selection.unwrap_or_else(|| "registry.yaml".into());
            let Ok(selection) = selection.into_string() else {
                return invalid_arguments();
            };
            let Some(mode) = Mode::disk(selection) else {
                return invalid_arguments();
            };
            return authoring::run(mode);
        }
        (None, None) => run_stdio(),
        (Some(arg), None) if arg == "--workspace-analysis" => {
            if let Err(error) = registry_language_server::run_workspace_analysis_stdio() {
                println!("{}", error.response());
                std::process::exit(1);
            }
        }
        (Some(arg), None) if arg == "--version" => {
            println!("registry-language-server {}", env!("CARGO_PKG_VERSION"));
        }
        (Some(arg), None) if arg == "--help" => {
            println!("Usage: registry-language-server [--workspace-analysis|--version|--help]");
            println!("       registry-language-server --authoring-prepare | --authoring-review");
            println!(
                "       registry-language-server --authoring-capabilities | --authoring-schemas"
            );
            println!("       registry-language-server --authoring-query [RELATIVE_ENTRY]");
            println!("       registry-language-server --authoring-snapshot");
            println!("--authoring-query reads one JSON question over the selected project in the current directory.");
            println!("--authoring-snapshot reads one trusted JSON capture with a question and no disk access.");
            println!(
                "Without options, serve the language protocol over standard input and output."
            );
            println!("--workspace-analysis reads one versioned JSON request from standard input.");
            println!("registry-language-server --native-authoring [--workspace-root ROOT --service FILE | --capture --service FILE]");
            println!("Read one native authoring JSON request from stdin. See NATIVE-AUTHORING.md.");
        }
        _ => return invalid_arguments(),
    }
    ExitCode::SUCCESS
}

// Only stdio needs a long-lived async runtime. One-shot queries run synchronously.
#[tokio::main]
async fn run_stdio() {
    registry_language_server::run_stdio().await;
}

fn invalid_arguments() -> ExitCode {
    eprintln!("error: unrecognized language-server arguments; run with --help");
    ExitCode::from(2)
}
