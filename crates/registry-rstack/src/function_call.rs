// SPDX-License-Identifier: Apache-2.0

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use registry_platform_yaml::LocalId;
use registry_thunderid_tooling::function_caller::{invoke, Call, CallError};

use super::CliFailure;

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
    pub(super) fn run(&self) -> Result<(), CliFailure> {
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
        let generated_key;
        let key = match key {
            Some(key) => key,
            None => {
                let minute = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| {
                        CliFailure::operational("cannot read the current UTC minute".to_owned())
                    })?
                    .as_secs()
                    / 60;
                generated_key = format!("{function}-{minute}");
                &generated_key
            }
        };
        let answer = invoke(
            &caller,
            &Call {
                function: &function,
                subpath: path.as_deref(),
                method,
                body_file: body.as_deref(),
                key,
            },
        )
        .map_err(|error| match error {
            CallError::Usage(message) => CliFailure::from(message),
            CallError::Operational(message) => CliFailure::operational(message.to_owned()),
        })?;
        let mut output = io::stdout().lock();
        output
            .write_all(&answer.body)
            .and_then(|()| output.flush())
            .map_err(|_| CliFailure::operational("cannot write the function answer".to_owned()))?;
        match answer.status {
            200..=299 => Ok(()),
            400..=499 => Err(CliFailure::reported(1)),
            _ => Err(CliFailure::reported(3)),
        }
    }
}
