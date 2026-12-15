// SPDX-License-Identifier: Apache-2.0
#[tokio::main]
async fn main() -> std::process::ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "coordinatorctl",
            api_version: registry_coordinator::cli::CTL_REPORT_API_VERSION,
            kind: registry_coordinator::cli::CTL_REPORT_KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    registry_coordinator::cli::run().await
}
