// SPDX-License-Identifier: Apache-2.0

#[tokio::main]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some(std::ffi::OsStr::new("--native-authoring")) {
        let (reply, status) = registry_language_server::native_authoring::run(args);
        println!("{reply}");
        std::process::exit(status);
    }
    match (first, args.next()) {
        (None, None) => registry_language_server::run_stdio().await,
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
            println!(
                "Without options, serve the language protocol over standard input and output."
            );
            println!("--workspace-analysis reads one versioned JSON request from standard input.");
            println!("registry-language-server --native-authoring [--workspace-root ROOT --service FILE | --capture --service FILE]");
            println!("Read one native authoring JSON request from stdin. See NATIVE-AUTHORING.md.");
        }
        _ => {
            eprintln!("error: unrecognized language-server arguments; run with --help");
            std::process::exit(2);
        }
    }
}
