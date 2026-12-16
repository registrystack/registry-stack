// SPDX-License-Identifier: Apache-2.0

use std::os::unix::process::CommandExt;
use std::path::PathBuf;

use super::{
    inherit_invocation_lease, resolve_dev_host, Cli, CliFailure, DevNeeds, ReportFormat,
    DEV_RUNNER_COMMAND,
};

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("mode")
    .required(true)
    .args(["admin_url_file", "admin_url_env", "print_sql"])))]
pub(super) struct Args {
    /// manifest.json from the exported functions bundle.
    #[arg(long, value_name = "FILE")]
    manifest: PathBuf,
    /// PostgreSQL connection to provision. Repeat for each connection.
    #[arg(long, value_name = "NAME")]
    provided: Vec<String>,
    /// Provision the service store's database and role. Deployment tools pass it when the manifest declares a store.
    #[arg(long)]
    store: bool,
    /// File containing the administrator database URL.
    #[arg(long, value_name = "FILE")]
    admin_url_file: Option<PathBuf>,
    /// Environment variable containing the administrator database URL.
    #[arg(long, value_name = "VAR")]
    admin_url_env: Option<String>,
    /// Print the SQL without connecting to PostgreSQL.
    #[arg(long)]
    print_sql: bool,
    /// PEM roots for verifying the PostgreSQL server certificate.
    #[arg(long, value_name = "FILE")]
    ca_file: Option<PathBuf>,
    /// Directory of connection credentials. With --print-sql, create missing credentials here.
    #[arg(long, value_name = "DIR")]
    credential_directory: Option<PathBuf>,
}

impl Args {
    pub(super) fn run(&self, cli: &Cli, format: Option<ReportFormat>) -> Result<(), CliFailure> {
        let (mut command, lease) = resolve_dev_host(cli, &DevNeeds::any_host())?;
        command
            .args([DEV_RUNNER_COMMAND, "hosted-service-provision", "--manifest"])
            .arg(&self.manifest);
        for name in &self.provided {
            command.arg("--provided").arg(name);
        }
        if self.store {
            command.arg("--store");
        }
        if let Some(file) = &self.admin_url_file {
            command.arg("--admin-url-file").arg(file);
        }
        if let Some(var) = &self.admin_url_env {
            command.arg("--admin-url-env").arg(var);
        }
        if self.print_sql {
            command.arg("--print-sql");
        }
        if let Some(file) = &self.ca_file {
            command.arg("--ca-file").arg(file);
        }
        if let Some(directory) = &self.credential_directory {
            command.arg("--credential-directory").arg(directory);
        }
        if let Some(format) = format {
            command.arg("--format").arg(match format {
                ReportFormat::Human => "human",
                ReportFormat::Json => "json",
            });
        }
        if let Some(lease) = &lease {
            inherit_invocation_lease(lease)?;
        }
        Err(CliFailure::operational(format!(
            "cannot launch the service provisioning host: {}",
            command.exec()
        )))
    }
}
