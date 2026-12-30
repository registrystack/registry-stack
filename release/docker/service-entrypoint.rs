// SPDX-License-Identifier: Apache-2.0
//! Image-only entrypoint. A successful selection replaces PID 1 with the
//! original release executable. No shell, PATH lookup or service supervisor.
use std::{
    env,
    ffi::OsStr,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, ExitCode},
};

const PRODUCTS: &[&str] = &[
    "breg",
    "casework",
    "documents",
    "evidence",
    "flow-host",
    "notifications",
    "booking",
    "discovery",
    "registry-document-generation",
    "registry-mcp",
    "confirmation",
    "evidence-oid4vci",
    "evidence-oid4vp",
];
const TOOLS: &[&str] = &[
    "bregctl",
    "caseworkctl",
    "documentsctl",
    "evidencectl",
    "notificationsctl",
    "bookingctl",
    "evidence",
    "flow",
    "flow-host",
    "flow-runtime",
    "discoveryctl",
    "registry-document-generation",
];

fn main() -> ExitCode {
    let (name, commands) = match env::current_exe()
        .as_deref()
        .ok()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
    {
        Some("registry-service-runtime") => ("registry-service-runtime", PRODUCTS),
        Some("registry-service-tools") => ("registry-service-tools", TOOLS),
        _ => {
            eprintln!("Cannot identify service image.");
            return ExitCode::FAILURE;
        }
    };
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let usage = || {
        format!(
            "Usage: {name} <command> [args...]\nChoices: {}",
            commands.join(", ")
        )
    };
    match command.as_deref().and_then(OsStr::to_str) {
        Some("--version") if args.len() == 0 => {
            println!("{name} {}", env!("RELEASE_TAG").trim_start_matches('v'));
            ExitCode::SUCCESS
        }
        Some("--help") if args.len() == 0 => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Some(binary) if commands.contains(&binary) => {
            let mut child = Command::new(format!("/usr/local/bin/{binary}"));
            let args = args.collect::<Vec<_>>();
            // Keep the four-product image's exact invocation usable by the
            // existing chart and signed Evidence proof. Pass native argv through.
            if name == "registry-service-runtime"
                && matches!(args.as_slice(), [flag, file] if flag == "--runtime-config" && Path::new(file).is_absolute())
            {
                if binary == "evidence" {
                    child.arg("serve");
                }
                child.args(args);
                if matches!(binary, "notifications" | "casework") {
                    child.arg("serve");
                }
            } else {
                child.args(args);
            }
            let error = child.exec();
            eprintln!("Could not start {binary}: {error}");
            ExitCode::FAILURE
        }
        _ => {
            eprintln!("{}", usage());
            ExitCode::from(2)
        }
    }
}
