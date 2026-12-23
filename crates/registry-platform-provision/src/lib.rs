// SPDX-License-Identifier: Apache-2.0
//! Product-free PostgreSQL provisioning for Registry Stack runtimes.
//!
//! A product describes what it needs from an empty server as data
//! ([`ProductDatabase`]) and names its roles and database ([`ProvisionTarget`]).
//! [`plan`] turns those into an ordered list of statements. [`render_script`]
//! prints that list for an administrator to review and run with `psql`. The
//! printed script never holds a password or a password verifier.
//!
//! [`execute`] runs the same plan against a server as an administrator over
//! verified TLS ([`admin_config`]) by default, or over loopback plaintext when
//! configured with `DatabaseTransport::LoopbackPlaintext`
//! ([`admin_config_with_transport`]). It checks the server version first, creates
//! only what is absent, refuses what exists in another shape, and names the one
//! statement an administrator role lacks the privilege for. Role passwords
//! reach the server as SCRAM-SHA-256 verifiers and never reach an error or a
//! report. [`verify_logins`] then opens a session as each product role.

mod admin;
#[cfg(feature = "cli")]
pub mod cli;
mod execute;
mod functions;
mod plan;
#[cfg(feature = "cli")]
mod refusal;
pub mod sql;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;

pub use admin::{
    admin_config, admin_config_with_resolver, admin_config_with_transport, AdminConfig,
    AdminConfigError,
};
pub use execute::{
    execute, execute_functions, execute_recording, execute_recording_on, list_retired_policy_roles,
    verify_logins, ConnectionOutcome, Failure, FunctionDiagnostic, FunctionFailure,
    FunctionOutcome, Mode, Outcome, ProvisionError, RetainedDatabase, RetiredRole,
    StatementOutcome,
};
pub use functions::{render_function_script, FunctionPlan};

pub use plan::{
    plan, plan_with_policy_roles, render_script, verify_server_version, DerivedPolicyRole,
    ExtensionSetup, Needs, Plan, PlanError, PolicyRoleConstraint, PolicyRolePlan, Probe,
    ProductDatabase, ProvisionTarget, RoleCredential, SchemaLayout, Scope, Spatial, Statement,
    UnsupportedPostgres,
};

#[cfg(feature = "cli")]
pub use cli::{
    provision_transport, report_nothing_to_provision, run_provision, run_provision_in_section,
    run_provision_with_policy_roles, ProvisionArgs, ProvisionInput, ReportPolicyRole,
    RetiredPolicyRole,
};
#[cfg(feature = "cli")]
pub use refusal::{
    ca_bundle_refusal, ca_bundle_refusal_code, read_ca_bundle, secret_refusal, secret_refusal_code,
    url_not_text_refusal,
};
