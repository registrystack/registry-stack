// SPDX-License-Identifier: Apache-2.0
//! Hosted function operations for the plain Registry Stack launcher.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use registry_platform_yaml::LocalId;
use registry_thunderid_tooling::function_caller::{invoke, Call, CallError};
use registry_thunderid_tooling::identity_generate::{
    generate_on_host, FunctionKeyChange, FunctionKeyOptions,
};
use registry_thunderid_tooling::ToolingError;

#[derive(clap::Args, Debug)]
pub(super) struct FunctionCall {
    #[arg(long)]
    caller: PathBuf,
    #[arg(long)]
    path: Option<String>,
    #[arg(long, default_value = "POST")]
    method: String,
    #[arg(long)]
    body: Option<PathBuf>,
    #[arg(long)]
    key: Option<String>,
    function: String,
}

#[derive(clap::Args, Debug)]
pub(super) struct FunctionIdentity {
    #[arg(long)]
    deployment: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    expected_issuer: Option<String>,
    #[arg(long)]
    reuse_keys_from: Option<PathBuf>,
    #[arg(long, requires = "reuse_keys_from")]
    rotate_function_key: Option<String>,
    #[arg(
        long,
        num_args = 2,
        action = clap::ArgAction::Set,
        requires = "reuse_keys_from",
        conflicts_with = "rotate_function_key"
    )]
    retire_function_key: Vec<String>,
    #[arg(long, required = true)]
    facts: Vec<PathBuf>,
}

pub(super) fn call(args: FunctionCall, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let outcome = (|| {
        let function = LocalId::new(args.function)
            .map_err(|_| CallError::Usage("function must be a local identifier"))?;
        let key = match args.key {
            Some(key) => key,
            None => {
                let minute = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| CallError::Operational("cannot read the current UTC minute"))?
                    .as_secs()
                    / 60;
                format!("{function}-{minute}")
            }
        };
        let answer = invoke(
            &args.caller,
            &Call {
                function: &function,
                subpath: args.path.as_deref(),
                method: &args.method,
                body_file: args.body.as_deref(),
                key: &key,
            },
        )?;
        stdout
            .write_all(&answer.body)
            .and_then(|()| stdout.flush())
            .map_err(|_| CallError::Operational("cannot write the function answer"))?;
        Ok(match answer.status {
            200..=299 => 0,
            400..=499 => 1,
            _ => 3,
        })
    })();
    match outcome {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let code = match error {
                CallError::Usage(_) => 2,
                CallError::Operational(_) => 3,
            };
            diagnostic(stderr, &error, code)
        }
    }
}

pub(super) fn identity(
    args: FunctionIdentity,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let change = match (
        &args.rotate_function_key,
        args.retire_function_key.as_slice(),
    ) {
        (Some(client), []) => Some(FunctionKeyChange::Rotate { client }),
        (None, [client, kid]) => Some(FunctionKeyChange::Retire { client, kid }),
        (None, []) => None,
        _ => return diagnostic(stderr, &"choose one function key rotation step", 2),
    };
    match generate_on_host(
        &args.deployment,
        &args.facts,
        &args.output,
        args.expected_issuer.as_deref(),
        FunctionKeyOptions {
            previous: args.reuse_keys_from.as_deref(),
            change,
        },
    ) {
        Ok(summary) => {
            if serde_json::to_writer(&mut *stdout, &summary).is_ok() && stdout.flush().is_ok() {
                ExitCode::SUCCESS
            } else {
                diagnostic(stderr, &"could not write the generated identity summary", 3)
            }
        }
        Err(error) => {
            let code = match error {
                ToolingError::FileRefused { .. }
                | ToolingError::IdentityRefused { .. }
                | ToolingError::InvalidDescription { .. }
                | ToolingError::OutputExists => 1,
                _ => 3,
            };
            diagnostic(stderr, &error, code)
        }
    }
}

fn diagnostic(stderr: &mut dyn Write, message: &dyn std::fmt::Display, code: u8) -> ExitCode {
    ExitCode::from(if writeln!(stderr, "rstack: {message}").is_ok() {
        code
    } else {
        3
    })
}
