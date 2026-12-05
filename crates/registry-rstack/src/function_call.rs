// SPDX-License-Identifier: Apache-2.0

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use clap::Subcommand;
use registry_platform_yaml::LocalId;

use super::{
    inherit_invocation_lease, resolve_dev_host, Cli, CliFailure, DevNeeds, DEV_RUNNER_COMMAND,
};

const CALLER_ENV: &str = "RSTACK_FUNCTION_CALLER";
const CALLER_USAGE: &str = "give a caller file with --caller or RSTACK_FUNCTION_CALLER";

#[derive(Subcommand)]
pub(super) enum FunctionCommand {
    /// Send one request and print the function's response body.
    Call {
        /// Function ID declared in service.yaml.
        function: String,
        /// Path below the function's machine route.
        #[arg(long)]
        path: Option<String>,
        /// HTTP request method.
        #[arg(long, default_value = "POST")]
        method: String,
        /// File containing the request body.
        #[arg(long)]
        body: Option<PathBuf>,
        /// Idempotency key. Defaults to the function ID and current UTC minute.
        #[arg(long)]
        key: Option<String>,
        /// Generated caller file. Defaults to RSTACK_FUNCTION_CALLER.
        #[arg(long)]
        caller: Option<PathBuf>,
        /// Service role to call as in the running development preview.
        #[arg(long = "as", value_name = "ROLE")]
        role: Option<String>,
    },
}

impl FunctionCommand {
    pub(super) fn run(&self, cli: &Cli) -> Result<(), CliFailure> {
        let Self::Call {
            function,
            path,
            method,
            body,
            key,
            caller,
            role,
        } = self;
        let caller = caller
            .clone()
            .or_else(|| {
                role.is_none()
                    .then(|| std::env::var_os(CALLER_ENV).map(PathBuf::from))
                    .flatten()
            })
            .filter(|path| !path.as_os_str().is_empty());
        if role.is_some() && caller.is_some() {
            return Err(CliFailure::from(
                "--as selects a role in a running development preview and takes no caller file",
            ));
        }
        let function = LocalId::new(function.as_str())
            .map_err(|_| CliFailure::from("function must be a local identifier"))?;
        let (mut command, lease) =
            resolve_dev_host(cli, &DevNeeds::any_host()).map_err(|error| {
                if caller.is_some() {
                    error
                } else {
                    CliFailure::from(CALLER_USAGE)
                }
            })?;
        command.args([DEV_RUNNER_COMMAND, "hosted-function-call"]);
        if let Some(caller) = &caller {
            command.arg("--caller").arg(caller);
        }
        if let Some(role) = role {
            command.arg("--as").arg(role);
        }
        command.arg("--method").arg(method);
        if let Some(path) = path {
            command.arg("--path").arg(path);
        }
        if let Some(body) = body {
            command.arg("--body").arg(body);
        }
        if let Some(key) = key {
            command.arg("--key").arg(key);
        }
        if let Some(lease) = &lease {
            inherit_invocation_lease(lease)?;
        }
        command.arg("--").arg(function.as_str());
        if caller.is_none() {
            return call_without_file(&mut command);
        }
        let error = command.exec();
        Err(CliFailure::operational(format!(
            "cannot launch the function caller host: {error}"
        )))
    }
}

fn call_without_file(command: &mut Command) -> Result<(), CliFailure> {
    fn call(command: &mut Command) -> io::Result<(bool, i32)> {
        let mut child = command.stderr(Stdio::piped()).spawn()?;
        let mut diagnostic = BufReader::new(child.stderr.take().expect("piped stderr"));
        let mut first = Vec::new();
        diagnostic.read_until(b'\n', &mut first)?;
        // Older hosts have no preview function entry. Preserve the usage
        // message, while relaying current hosts' generated keys immediately.
        let unsupported = first.starts_with(b"error: unrecognized subcommand");
        if unsupported {
            io::copy(&mut diagnostic, &mut io::sink())?;
        } else {
            let mut stderr = io::stderr().lock();
            stderr.write_all(&first)?;
            stderr.flush()?;
            io::copy(&mut diagnostic, &mut stderr)?;
        }
        Ok((unsupported, child.wait()?.code().unwrap_or(3)))
    }
    match call(command) {
        Ok((true, 2)) => Err(CALLER_USAGE.into()),
        Ok((_, 0)) => Ok(()),
        Ok((_, code)) => Err(CliFailure::reported(code)),
        Err(error) => Err(CliFailure::operational(format!(
            "cannot launch the function caller host: {error}"
        ))),
    }
}
