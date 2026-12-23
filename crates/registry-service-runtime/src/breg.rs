// SPDX-License-Identifier: Apache-2.0

use super::{logging, usage_error, Product};
use registry_breg::startup::{self, OperationalEvent, StartupError, StartupInputs};
use registry_platform_config::DeclaredPosture;
use std::{path::Path, process::ExitCode};
use tracing_subscriber::filter::LevelFilter;

pub(super) async fn serve(path: &Path, declared: DeclaredPosture) -> Result<(), ExitCode> {
    let environment = match std::env::var("BREG_LOG") {
        Ok(level) if startup::operational_log_level(Some(&level)).is_ok() => Some(level),
        Err(std::env::VarError::NotPresent) => None,
        _ => {
            logging::initialize(Product::Breg, LevelFilter::ERROR);
            OperationalEvent::StoppedWithError(StartupError::Logging).emit();
            return Err(usage_error("BREG_LOG must be one of error, warn, or info"));
        }
    };
    let loaded = StartupInputs::load(path, declared);
    let configured = loaded
        .as_ref()
        .map(|inputs| inputs.config().log_level().as_str())
        .unwrap_or("info");
    let level = startup::select_operational_log_level(environment.as_deref(), configured)
        .expect("environment and runtime levels were validated");
    logging::initialize(Product::Breg, level);
    OperationalEvent::StartupBegan.emit();
    let inputs = loaded.map_err(|error| {
        let error = match error {
            StartupError::RuntimeConfig(cause) => {
                eprint!("{}", cause.render_human(Some(path)));
                startup::map_runtime_config_error(cause)
            }
            other => other,
        };
        stopped(error)
    })?;
    let clients_unrestricted = inputs
        .config()
        .authentication()
        .oidc()
        .admits_every_client();
    let prepared = inputs.prepare().await.map_err(|error| {
        if let StartupError::RuntimeConfig(cause) = &error {
            eprint!("{}", cause.render_human(Some(path)));
        }
        stopped(error)
    })?;
    OperationalEvent::RoleMode(prepared.role_mode()).emit();
    if clients_unrestricted {
        OperationalEvent::ClientsUnrestricted.emit();
    }
    for advisory in prepared.postgres_advisories() {
        OperationalEvent::PostgresBaselineAdvisory(advisory.clone()).emit();
    }
    if !prepared.blocked_hook_deliveries().is_empty() {
        OperationalEvent::HookDeliveriesBlocked.emit();
    }
    startup::serve(prepared).await.map_err(stopped)
}

fn stopped(error: StartupError) -> ExitCode {
    eprintln!("breg: service stopped. Check the operational log for the refusal.");
    OperationalEvent::StoppedWithError(error).emit();
    ExitCode::FAILURE
}
