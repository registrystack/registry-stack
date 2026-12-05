// SPDX-License-Identifier: Apache-2.0

use std::os::unix::process::CommandExt;
use std::path::PathBuf;

use clap::Subcommand;
use registry_platform_yaml::LocalId;

use super::{
    inherit_invocation_lease, resolve_dev_host, Cli, CliFailure, DevNeeds, DEV_RUNNER_COMMAND,
};

const CALLER_ENV: &str = "RSTACK_FUNCTION_CALLER";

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
        /// Role supplied by the preview issuer in a future rstack dev release step.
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
        if role.is_some() {
            return Err(CliFailure::from(
                "--as requires the later rstack dev preview issuer release step",
            ));
        }
        let caller = caller
            .clone()
            .or_else(|| std::env::var_os(CALLER_ENV).map(PathBuf::from))
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or_else(|| {
                CliFailure::from("give a caller file with --caller or RSTACK_FUNCTION_CALLER")
            })?;
        let function = LocalId::new(function.as_str())
            .map_err(|_| CliFailure::from("function must be a local identifier"))?;
        let (mut command, lease) = resolve_dev_host(cli, &DevNeeds::any_host())?;
        command
            .args([DEV_RUNNER_COMMAND, "hosted-function-call"])
            .arg("--caller")
            .arg(caller)
            .arg("--method")
            .arg(method);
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
        let error = command.arg("--").arg(function.as_str()).exec();
        Err(CliFailure::operational(format!(
            "cannot launch the function caller host: {error}"
        )))
    }
}
