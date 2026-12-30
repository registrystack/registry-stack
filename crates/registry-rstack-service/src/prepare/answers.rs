// SPDX-License-Identifier: Apache-2.0
//! The answers of an operator, as the installation reads them.
//!
//! [`super::questions`] decides which of the optional members a service needs,
//! and [`super::check_answers`] names the question of a missing answer.

use std::collections::BTreeMap;

use registry_platform_yaml::{LocalId, Url};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationAnswers {
    pub(super) office: Office,
    pub(super) database: DatabaseServer,
    pub(super) sign_in: SignIn,
    /// The registers of the service, by the name of their project.
    #[serde(default)]
    pub(super) registers: BTreeMap<LocalId, RegisterAnswers>,
    /// The Flow projects of the service, by their name.
    #[serde(default)]
    pub(super) flows: BTreeMap<LocalId, FlowAnswers>,
}

impl InstallationAnswers {
    /// Host and port of the PostgreSQL server.
    pub fn database_server(&self) -> &str {
        &self.database.server
    }

    /// The certificate authority of the PostgreSQL server.
    pub fn database_authority(&self) -> &str {
        &self.database.authority_file
    }

    /// The public keys of the sign-in service. Only Flow needs them.
    pub fn sign_in_keys(&self) -> Option<&str> {
        self.sign_in.keys_file.as_deref()
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Office {
    /// Short name of the office that runs the installation.
    pub name: LocalId,
    /// Name of the environment, for example production or test.
    pub environment: LocalId,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DatabaseServer {
    /// Host and port of the PostgreSQL server.
    pub server: String,
    /// Absolute path of the PEM file with the certificate authority of the server.
    pub authority_file: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SignIn {
    /// The issuer that the sign-in service writes into its tokens.
    pub issuer: Url,
    /// The algorithm that signs the tokens. A service with a register needs it.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// Absolute path of the JSON Web Key Set with the public keys. A service with a flow needs it.
    #[serde(default)]
    pub keys_file: Option<String>,
    /// The client that the sign-in service gives to each role.
    #[serde(default)]
    pub clients: BTreeMap<LocalId, String>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RegisterAnswers {
    /// IP address and port that the register listens on.
    pub listen: String,
    /// The audience of a token for the register.
    pub audience: String,
    /// Address under which a flow reaches the register.
    #[serde(default)]
    pub url: Option<Url>,
    /// How many days the register keeps its audit file.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub audit_retention_days: u32,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FlowAnswers {
    /// IP address and port that Flow listens on.
    pub listen: String,
    /// The audience of a token for Flow.
    pub audience: String,
    /// The role that may release a blocked request, or `nobody`.
    pub released_by: String,
    pub retention: Retention,
    /// The systems outside the service, by the name of their connection.
    #[serde(default)]
    pub outside: BTreeMap<LocalId, OutsideAnswers>,
}

/// How long Flow keeps what belongs to a request that has ended.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Retention {
    /// Days until the content of a request is deleted.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub content_days: u32,
    /// Days until the steps and receipts of a request are deleted.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub history_days: u32,
    /// Days until an entry that is in the audit file is deleted from the database.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub audit_list_days: u32,
    /// Days that the office keeps its backups. Flow deletes nothing by it.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3650)))]
    pub backup_days: u32,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct OutsideAnswers {
    /// Address of the system.
    pub url: Url,
    /// Private address ranges that the system may answer from. Empty for a public address.
    pub networks: Vec<String>,
}

/// The members of the answers file for the published schema.
#[cfg(feature = "schema")]
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(InstallationAnswers)
}
