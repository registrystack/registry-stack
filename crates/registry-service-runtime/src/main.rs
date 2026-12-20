// SPDX-License-Identifier: Apache-2.0
//! Serve one production product per process. Only the selected product
//! loads a runtime document, opens resources and owns request handling.

mod breg;
mod logging;

use registry_messaging::{activation, dispatch::Transports, runtime as messaging};
use registry_platform_config::{DeclaredPosture, Posture};
use std::{ffi::OsString, path::PathBuf, process::ExitCode, sync::Arc};
use tracing_subscriber::filter::LevelFilter;

const USAGE: &str = "Usage: registry-service-runtime <product> --runtime-config /absolute/path
Serve one production product: breg, casework, coordinator, messaging, or evidence.";

#[derive(Clone, Copy)]
enum Product {
    Breg,
    Casework,
    Coordinator,
    Messaging,
    Evidence,
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (product, path) = match arguments.as_slice() {
        [flag] if flag == "--version" => {
            println!(
                "registry-service-runtime {}",
                registry_platform_buildinfo::DISPLAY_VERSION
            );
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [name, flag, file]
            if flag == "--runtime-config" && std::path::Path::new(file).is_absolute() =>
        {
            let product = match name.to_str() {
                Some("breg") => Product::Breg,
                Some("casework") => Product::Casework,
                Some("coordinator") => Product::Coordinator,
                Some("messaging") => Product::Messaging,
                Some("evidence") => Product::Evidence,
                _ => return usage_error(USAGE),
            };
            (product, PathBuf::from(file))
        }
        _ => return usage_error(USAGE),
    };

    let declared = match registry_platform_config::declared(None) {
        Ok(declared) if declared.posture == Posture::Production => declared,
        Ok(_) => {
            return usage_error(
                "platform.posture.conflict: this executable serves production only. \
                 Unset REGISTRY_STACK_POSTURE or set it to production.",
            )
        }
        Err(error) => {
            return usage_error(&format!(
                "{}: unset REGISTRY_STACK_POSTURE or set it to production.",
                error.code()
            ))
        }
    };
    match serve(product, path, declared).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

fn failure(product: &str, error: impl std::fmt::Display) -> ExitCode {
    eprintln!("{product}: {error}");
    ExitCode::FAILURE
}

async fn serve(product: Product, path: PathBuf, declared: DeclaredPosture) -> Result<(), ExitCode> {
    let shutdown = || {
        registry_platform_httpsec::shutdown_signal().map_err(|_| {
            failure(
                "registry-service-runtime",
                "could not install stop signal handlers",
            )
        })
    };
    match product {
        // BReg installs its own signal handlers before binding the listener.
        Product::Breg => breg::serve(&path, declared).await,
        Product::Casework => {
            let level = registry_casework::operational_log_level(
                std::env::var("CASEWORK_LOG").ok().as_deref(),
            )
            .map_err(|error| usage_error(&error.to_string()))?;
            logging::initialize(product, level);
            registry_casework::serve_from_path_until(path, declared, shutdown()?)
                .await
                .map_err(|error| {
                    let exit = failure("casework", &error);
                    if let Some(report) = error.configuration_report() {
                        eprint!("{}", report.render_human());
                    }
                    exit
                })
        }
        Product::Coordinator => {
            logging::initialize(product, LevelFilter::INFO);
            registry_coordinator::service::serve_from_path_until(path, declared, shutdown()?)
                .await
                .map_err(|error| failure("coordinator", error))
        }
        Product::Messaging => {
            let level =
                messaging::operational_log_level(std::env::var("MESSAGING_LOG").ok().as_deref())
                    .map_err(|error| usage_error(&error.to_string()))?;
            logging::initialize(product, level);
            messaging::serve_from_path_until(path, declared, Transports::new(), shutdown()?)
                .await
                .map_err(|error| match error {
                    messaging::RuntimeError::Activation(
                        activation::ActivationError::PostureMismatch { message, action },
                    ) => failure(
                        "messaging",
                        format_args!(
                            "{}: {message}\n  next: {action}",
                            activation::POSTURE_MISMATCH
                        ),
                    ),
                    other => failure("messaging", other),
                })
        }
        Product::Evidence => {
            use registry_evidence::cli::{
                removed_runtime_input, REMOVED_RUNTIME_ENVIRONMENT_VARIABLE,
            };
            use registry_evidence::{bundle::DeploymentInputs, runtime::EvidenceRuntime, server};
            if let Some(message) = removed_runtime_input(
                std::iter::empty::<OsString>(),
                std::env::var_os(REMOVED_RUNTIME_ENVIRONMENT_VARIABLE).is_some(),
            ) {
                return Err(usage_error(message));
            }
            // Keep dependency traces out of operational logs and preserve
            // audit writer warnings independently of the selected verbosity.
            let level = match std::env::var("EVIDENCE_LOG").as_deref() {
                Err(std::env::VarError::NotPresent) | Ok("info") => LevelFilter::INFO,
                Ok("warn") => LevelFilter::WARN,
                Ok("error") => LevelFilter::ERROR,
                _ => {
                    return Err(usage_error(
                        "EVIDENCE_LOG must be one of error, warn, info.",
                    ))
                }
            };
            logging::initialize(product, level);
            let shutdown = shutdown()?;
            let inputs = DeploymentInputs::load(&path, declared)
                .map_err(|error| failure("evidence", error))?;
            inputs.runtime().posture.log_startup();
            let runtime = EvidenceRuntime::initialize_from(inputs)
                .await
                .map_err(|error| failure("evidence", error))?;
            server::serve(Arc::new(runtime), shutdown)
                .await
                .map_err(|error| failure("evidence", error))
        }
    }
}
